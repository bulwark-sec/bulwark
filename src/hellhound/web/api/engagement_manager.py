"""Owns running engagements: thread-per-engagement, fire-and-forget.

The HTTP route validates the scope, then hands off to ``start`` which
spawns a worker thread that (a) calls the heavy ``build_engagement``
(Docker + egress check + AgentLoop construction), (b) wires
``loop.on_event`` to the publisher, (c) drives ``loop.run`` to
completion, and (d) cleans up the sandbox in a ``finally``.

Lifecycle events (``engagement.starting`` / ``ready`` / ``done`` /
``failed``) are emitted onto the same publisher so the web UI can follow
the engagement on /run without polling. The ``builder`` is injectable so
tests can avoid real Docker / API calls.

State is also stored on `RunningEngagement` so the UI can poll
``/api/engagements/{id}/status`` for the current snapshot (useful after
a page reload — the event stream only carries new events).
"""

import contextlib
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from hellhound.config import ScopeConfig
from hellhound.engagement import (
    EngagementBundle,
    build_bootstrap_message,
    build_engagement,
)
from hellhound.web.api.demo_runner import (
    DEMO_SCRIPT,
    run_demo_script,
    seed_demo_vault,
)

Publisher = Callable[[dict[str, Any]], None]
Builder = Callable[..., EngagementBundle]
EngagementState = Literal["starting", "ready", "running", "done", "failed"]

# docker emits hundreds of "Downloading"/"Extracting" ticks during a 2.2 GB
# pull — throttle those so we don't flood the WS / 256-entry backlog. Layer
# start/complete events (everything else) always pass through.
_PULL_THROTTLE_S = 0.3
_PULL_HIGH_FREQ = ("Downloading", "Extracting")


def _make_image_pull_cb(
    publisher: Publisher, engagement_id: str
) -> Callable[[dict[str, Any]], None]:
    """Translate raw docker pull events into throttled `sandbox.image_pull`
    events the /run page can render as a download bar."""
    last_emit = 0.0

    def _on_pull(event: dict[str, Any]) -> None:
        nonlocal last_emit
        status = str(event.get("status", ""))
        now = time.monotonic()
        if status in _PULL_HIGH_FREQ and (now - last_emit) < _PULL_THROTTLE_S:
            return
        last_emit = now
        publisher(
            {
                "type": "sandbox.image_pull",
                "id": engagement_id,
                "status": status,
                "layer": event.get("id"),
                "detail": event.get("progressDetail") or {},
            }
        )

    return _on_pull


@dataclass
class EngagementSpawnRequest:
    cfg: ScopeConfig
    provider: str
    api_key: str
    operator_task: str
    model: str | None = None
    thinking: str | None = None
    max_steps: int = 30


@dataclass
class RunningEngagement:
    id: str
    thread: threading.Thread
    bundle: EngagementBundle | None = field(default=None)
    state: EngagementState = "starting"
    started_at: float = field(default_factory=time.time)
    finished_at: float | None = None
    error: str | None = None
    error_type: str | None = None
    # Demo engagements skip the heavy build_engagement path entirely;
    # their vault_dir is surfaced here so the status route + the /vault
    # page see it the same way they see a real bundle.vault_dir.
    vault_dir_override: Path | None = None


class EngagementManager:
    def __init__(
        self,
        *,
        engagements_dir: Path,
        builder: Builder | None = None,
    ) -> None:
        self._engagements_dir = engagements_dir
        self._builder = builder or build_engagement
        self._running: dict[str, RunningEngagement] = {}
        self._lock = threading.Lock()

    @property
    def engagements_dir(self) -> Path:
        return self._engagements_dir

    def get(self, engagement_id: str) -> RunningEngagement | None:
        with self._lock:
            return self._running.get(engagement_id)

    def get_status(self, engagement_id: str) -> dict[str, Any] | None:
        with self._lock:
            running = self._running.get(engagement_id)
            if running is None:
                return None
            status: dict[str, Any] = {
                "id": running.id,
                "state": running.state,
                "started_at": running.started_at,
            }
            if running.vault_dir_override is not None:
                status["vault_dir"] = str(running.vault_dir_override)
            elif running.bundle is not None:
                status["vault_dir"] = str(running.bundle.vault_dir)
            if running.finished_at is not None:
                status["finished_at"] = running.finished_at
            if running.error is not None:
                status["error"] = running.error
                status["error_type"] = running.error_type
            return status

    def start_demo(self, *, publisher: Publisher) -> str:
        """Spawn a demo engagement: seeds a fixture vault and replays a
        scripted sequence of events to ``publisher``. No Docker, no LLM,
        no real target. Used by /api/engagements/demo for evaluators
        and for iterating on the UI without paying for a real run."""
        engagement_id = f"demo-{uuid.uuid4().hex[:6]}"
        eng_root = self._engagements_dir / engagement_id
        vault_dir = eng_root / "vault"
        seed_demo_vault(vault_dir)

        def _worker_demo() -> None:
            self._set_state(engagement_id, "running")
            try:
                run_demo_script(
                    list(DEMO_SCRIPT),
                    publisher=publisher,
                    engagement_id=engagement_id,
                )
                self._set_state(engagement_id, "done")
            except Exception as exc:
                with self._lock:
                    running = self._running.get(engagement_id)
                    if running is not None:
                        running.state = "failed"
                        running.error = str(exc)
                        running.error_type = exc.__class__.__name__
            finally:
                with self._lock:
                    running = self._running.get(engagement_id)
                    if running is not None:
                        running.finished_at = time.time()

        thread = threading.Thread(
            target=_worker_demo,
            daemon=True,
            name=f"engagement-{engagement_id}",
        )
        with self._lock:
            self._running[engagement_id] = RunningEngagement(
                id=engagement_id, thread=thread,
                vault_dir_override=vault_dir,
            )
        thread.start()
        return engagement_id

    def start(
        self, request: EngagementSpawnRequest, *, publisher: Publisher
    ) -> str:
        engagement_id = uuid.uuid4().hex[:8]
        thread = threading.Thread(
            target=self._worker,
            args=(engagement_id, request, publisher),
            daemon=True,
            name=f"engagement-{engagement_id}",
        )
        with self._lock:
            self._running[engagement_id] = RunningEngagement(
                id=engagement_id, thread=thread
            )
        thread.start()
        return engagement_id

    def _set_state(self, engagement_id: str, state: EngagementState) -> None:
        with self._lock:
            running = self._running.get(engagement_id)
            if running is not None:
                running.state = state

    def _worker(
        self,
        engagement_id: str,
        request: EngagementSpawnRequest,
        publisher: Publisher,
    ) -> None:
        publisher({"type": "engagement.starting", "id": engagement_id})
        bundle: EngagementBundle | None = None
        try:
            bundle = self._builder(
                request.cfg,
                engagements_dir=self._engagements_dir,
                provider=request.provider,
                api_key=request.api_key,
                model=request.model,
                thinking=request.thinking,
                max_steps=request.max_steps,
                image_pull_cb=_make_image_pull_cb(publisher, engagement_id),
            )
            with self._lock:
                running = self._running.get(engagement_id)
                if running is not None:
                    running.bundle = bundle
                    running.state = "ready"
            bundle.loop.on_event = publisher
            publisher(
                {
                    "type": "engagement.ready",
                    "id": engagement_id,
                    "vault_dir": str(bundle.vault_dir),
                }
            )
            self._set_state(engagement_id, "running")
            # Wrap the operator's bare instruction with target / scope /
            # profile / budget / vault-layout context. Without this the
            # agent's first message has no target and it stalls asking
            # the operator for an IP (regression from the TUI rip).
            # The sandbox's reachable callback IP (VPN tun0 in sidecar mode,
            # else docker bridge) — surfaced so the agent uses it as LHOST.
            callback_ip: str | None = None
            with contextlib.suppress(Exception):
                callback_ip = bundle.sandbox.bridge_ip
            bootstrap = build_bootstrap_message(
                request.cfg,
                budget_usd=request.cfg.budget_usd,
                max_steps=request.max_steps,
                operator_task=request.operator_task,
                callback_ip=callback_ip,
            )
            bundle.loop.run(bootstrap)
            with self._lock:
                running = self._running.get(engagement_id)
                if running is not None:
                    running.state = "done"
                    running.finished_at = time.time()
            publisher({"type": "engagement.done", "id": engagement_id})
        except Exception as exc:
            with self._lock:
                running = self._running.get(engagement_id)
                if running is not None:
                    running.state = "failed"
                    running.finished_at = time.time()
                    running.error = str(exc)
                    running.error_type = exc.__class__.__name__
            publisher(
                {
                    "type": "engagement.failed",
                    "id": engagement_id,
                    "error": str(exc),
                    "error_type": exc.__class__.__name__,
                }
            )
        finally:
            if bundle is not None:
                with contextlib.suppress(Exception):
                    bundle.sandbox.stop()
