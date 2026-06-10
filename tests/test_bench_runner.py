"""Tests for BenchRunner._probe_vpn and per-box flow."""
from collections.abc import Callable
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.bench.box_list import BoxSpec
from hellhound.bench.config import BenchConfig
from hellhound.bench.flag_detect import FlagCandidate
from hellhound.bench.results import PwnStatus
from hellhound.bench.runner import BenchRunner


def _make_runner(
    tmp_path: Path,
    sandbox_factory: Callable[..., Any] | None = None,
) -> BenchRunner:
    cfg = BenchConfig(
        list_path=tmp_path / "list.yaml",
        runs_root=tmp_path / "runs",
        pause_between_box_s=0,
    )
    factory: Callable[..., Any] = sandbox_factory if sandbox_factory is not None else MagicMock()
    return BenchRunner(
        cfg=cfg, sprint_tag="test", model="kimi-code",
        engagement_factory=factory,
    )


def test_probe_vpn_returns_true_when_tcp_connect_succeeds(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)

    def fake_connect(ip: str, port: int, timeout: float) -> bool:
        assert ip == "10.129.53.88"
        return True

    runner._tcp_connect = fake_connect  # type: ignore[method-assign]
    box = BoxSpec(name="logging", ip="10.129.53.88", difficulty="medium", os="windows")
    assert runner._probe_vpn(box) is True


def test_probe_vpn_returns_false_when_unreachable(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    runner._tcp_connect = lambda ip, port, timeout: False  # type: ignore[method-assign]
    box = BoxSpec(name="x", ip="10.0.0.99", difficulty="easy", os="linux")
    assert runner._probe_vpn(box) is False


def test_runner_run_skips_box_when_vpn_down(tmp_path: Path) -> None:
    runner = _make_runner(tmp_path)
    runner._tcp_connect = lambda ip, port, timeout: False  # type: ignore[method-assign]
    boxes = [BoxSpec(name="logging", ip="10.0.0.1", difficulty="medium", os="windows")]
    results = runner.run(boxes, pwn_confirmer=lambda _box, _cands: ("none", [], []))
    assert len(results) == 1
    assert results[0].pwn_status == "box_down"
    assert results[0].metrics is None


def test_runner_run_happy_path_one_box(tmp_path: Path) -> None:
    from hellhound.vault import Vault

    fake_engagement = MagicMock()
    fake_engagement.vault_dir = tmp_path / "vault-1"
    (tmp_path / "vault-1").mkdir(parents=True)
    fake_engagement.loop = MagicMock()

    # When BenchRunner calls loop.run(...), simulate 42 steps' worth of
    # tool.call events so the collector tracks max_step_seen = 42.
    def fake_loop_run(_bootstrap: str) -> str:
        for step_n in range(1, 43):
            fake_engagement.loop.on_event({
                "type": "tool.call", "step": step_n,
                "name": "execute", "args": {},
            })
        return "completed"

    fake_engagement.loop.run = fake_loop_run
    fake_engagement.sandbox = MagicMock()

    def fake_factory(*args: object, **kwargs: object) -> MagicMock:
        return fake_engagement

    runner = _make_runner(tmp_path, sandbox_factory=fake_factory)
    runner._tcp_connect = lambda ip, port, timeout: True  # type: ignore[method-assign]

    confirmer_calls: list[tuple[str, int]] = []

    def fake_confirmer(
        box: BoxSpec, cands: list[FlagCandidate],
    ) -> tuple[PwnStatus, list[FlagCandidate], list[FlagCandidate]]:
        confirmer_calls.append((box.name, len(cands)))
        return "none", [], []

    boxes = [BoxSpec(name="logging", ip="10.0.0.1", difficulty="medium", os="windows")]
    results = runner.run(boxes, pwn_confirmer=fake_confirmer)
    assert len(results) == 1
    assert results[0].pwn_status == "none"
    assert results[0].metrics is not None
    assert results[0].metrics.steps_used == 42
    assert confirmer_calls == [("logging", 0)]   # empty vault → no candidates
    fake_engagement.sandbox.stop.assert_called_once()
    _ = Vault  # ensure import is exercised


def test_runner_run_handles_loop_exception(tmp_path: Path) -> None:
    fake_engagement = MagicMock()
    fake_engagement.vault_dir = tmp_path / "vault-2"
    (tmp_path / "vault-2").mkdir(parents=True)
    fake_engagement.loop = MagicMock()
    fake_engagement.loop.run = MagicMock(side_effect=RuntimeError("boom"))
    fake_engagement.sandbox = MagicMock()
    runner = _make_runner(tmp_path, sandbox_factory=lambda *a, **k: fake_engagement)
    runner._tcp_connect = lambda ip, port, timeout: True  # type: ignore[method-assign]
    boxes = [BoxSpec(name="x", ip="10.0.0.1", difficulty="easy", os="linux")]
    results = runner.run(boxes, pwn_confirmer=lambda b, c: ("none", [], []))
    assert results[0].pwn_status == "box_error"
    fake_engagement.sandbox.stop.assert_called_once()
