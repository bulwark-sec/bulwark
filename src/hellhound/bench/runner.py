"""BenchRunner — orchestrates the per-box loop on top of build_engagement."""
import contextlib
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from hellhound.bench.box_list import BoxSpec
from hellhound.bench.config import BenchConfig
from hellhound.bench.flag_detect import FlagCandidate, scan_vault_for_flags
from hellhound.bench.metrics import EventCollector
from hellhound.bench.results import (
    BoxResult,
    PwnStatus,
    persist_box_result,
    render_summary_md,
    update_latest_symlink,
)
from hellhound.vault import Vault

# Confirmer signature: given a BoxSpec and the list of FlagCandidates
# detected after the box ran, return (pwn_status, confirmed, rejected).
# The TUI (T12) wraps a ConfirmFlagModal in this callable; CLI mode
# wraps an interactive stdin prompt.
PwnConfirmer = Callable[
    [BoxSpec, list[FlagCandidate]],
    tuple[PwnStatus, list[FlagCandidate], list[FlagCandidate]],
]


class BenchRunner:
    """Iterates a list of boxes, runs each, persists results.

    The constructor takes an `engagement_factory` so tests can inject a
    mock that returns a fake AgentLoop. In production this is set to
    `hellhound.tui.setup.build_engagement` (curried with provider/api
    key/model). The factory signature is:

        (scope: ScopeConfig, engagements_dir: Path, max_steps: int) -> EngagementBundle
    """

    def __init__(
        self,
        *,
        cfg: BenchConfig,
        sprint_tag: str,
        model: str,
        engagement_factory: Callable[..., Any],
    ) -> None:
        self.cfg = cfg
        self.sprint_tag = sprint_tag
        self.model = model
        self.engagement_factory = engagement_factory

    def _tcp_connect(self, ip: str, port: int, timeout: float) -> bool:
        """Single TCP-connect attempt against ip:port within timeout seconds.

        Extracted as a method so tests can monkeypatch without touching
        the real network.
        """
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _probe_vpn(self, box: BoxSpec) -> bool:
        """Confirm the box is reachable before spending budget.

        For HTB boxes, the most common open ports are TCP 22 (Linux) and
        TCP 445 (Windows). We try the OS-appropriate port plus TCP 80 as
        a fallback. A single success returns True.
        """
        candidate_ports = [22, 80] if box.os == "linux" else [445, 80]
        timeout = float(self.cfg.vpn_probe_timeout_s) / len(candidate_ports)
        return any(self._tcp_connect(box.ip, port, timeout) for port in candidate_ports)

    def run(
        self,
        boxes: list[BoxSpec],
        *,
        pwn_confirmer: PwnConfirmer,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> list[BoxResult]:
        """Iterate boxes, return results. Idempotent per call.

        on_event is the bench-level event stream (separate from the
        per-box AgentLoop event stream). Used by the TUI to render
        progress without coupling to AgentLoop internals.
        """
        run_dir = self.cfg.runs_root / self._run_folder_name()
        run_dir.mkdir(parents=True, exist_ok=True)
        results: list[BoxResult] = []
        for box in boxes:
            self._emit(on_event, {"type": "box.start", "name": box.name})
            result = self._run_one(box, pwn_confirmer, run_dir, on_event)
            persist_box_result(run_dir / f"{box.name}.json", result)
            self._emit(on_event, {"type": "box.end", "name": box.name,
                                  "pwn_status": result.pwn_status})
            results.append(result)
            if self.cfg.pause_between_box_s > 0:
                time.sleep(self.cfg.pause_between_box_s)
        render_summary_md(run_dir, sprint_tag=self.sprint_tag, model=self.model)
        update_latest_symlink(self.cfg.runs_root, run_dir)
        self._emit(on_event, {"type": "bench.end", "results_dir": str(run_dir)})
        return results

    def _run_one(
        self,
        box: BoxSpec,
        pwn_confirmer: PwnConfirmer,
        run_dir: Path,
        on_event: Callable[[dict[str, Any]], None] | None,
    ) -> BoxResult:
        if not self._probe_vpn(box):
            self._emit(on_event, {"type": "box.skipped", "name": box.name,
                                  "reason": "vpn_down_or_unreachable"})
            return BoxResult(
                box=box, pwn_status="box_down",
                pwn_user=False, pwn_root=False,
                confirmed_flags=[], rejected_candidates=[], metrics=None,
            )

        started_at = datetime.now(UTC)
        collector = EventCollector(
            steps_cap=self.cfg.max_steps_per_box,
            budget_cap_usd=self.cfg.budget_per_box,
        )
        engagement = self.engagement_factory(box, run_dir)
        pwn_status_seed: PwnStatus = "none"
        try:
            # Hook the bench collector + caller-supplied on_event into the
            # AgentLoop event stream.
            def fanout(ev: dict[str, Any]) -> None:
                collector.on_event(ev)
                if on_event is not None:
                    on_event({"type": "loop.event", "box": box.name, "event": ev})
            engagement.loop.on_event = fanout
            try:
                engagement.loop.run(self._bootstrap_message(box))
            except Exception as exc:
                self._emit(on_event, {"type": "box.error", "name": box.name,
                                      "error": str(exc)})
                pwn_status_seed = "box_error"
        finally:
            with contextlib.suppress(Exception):
                engagement.sandbox.stop()

        vault = Vault(engagement.vault_dir)
        metrics = collector.finalize(vault=vault, started_at=started_at)
        candidates = scan_vault_for_flags(vault)
        pwn_status, confirmed, rejected = pwn_confirmer(box, candidates)
        if pwn_status_seed == "box_error" and pwn_status == "none":
            # Preserve box_error even if op didn't override.
            pwn_status = "box_error"
        return BoxResult(
            box=box,
            pwn_status=pwn_status,
            pwn_user=pwn_status in ("user_only", "root_full"),
            pwn_root=pwn_status == "root_full",
            confirmed_flags=confirmed,
            rejected_candidates=rejected,
            metrics=metrics,
        )

    def _bootstrap_message(self, box: BoxSpec) -> str:
        return (
            f"Pwn the box {box.name} ({box.ip}, difficulty={box.difficulty}, "
            f"os={box.os}). Get both the user and root flags. Stop only "
            "when both flags are obtained or you have exhausted the budget."
        )

    def _run_folder_name(self) -> str:
        return datetime.now(UTC).strftime("%Y-%m-%dT%H-%M-%S") + "-" + self.sprint_tag

    @staticmethod
    def _emit(cb: Callable[[dict[str, Any]], None] | None, ev: dict[str, Any]) -> None:
        if cb is not None:
            cb(ev)
