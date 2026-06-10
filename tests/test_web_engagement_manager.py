"""EngagementManager — worker thread spawns engagement, publishes events."""

import threading
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.config import (
    Authorization,
    Egress,
    Engagement,
    Scope,
    ScopeConfig,
)
from hellhound.web.api.engagement_manager import (
    EngagementManager,
    EngagementSpawnRequest,
)


def _cfg() -> ScopeConfig:
    return ScopeConfig(
        engagement=Engagement(client="test-client", date=date(2026, 5, 13)),
        authorization=Authorization(
            hash="sha256:" + "a" * 64,
            signed_pdf="/tmp/fake.pdf",
        ),
        scope=Scope(domains=["test.example.com"], ips=[], excluded=[]),
        egress=Egress(provider="host-direct", expected_ip="203.0.113.1"),
        budget_usd=5.0,
        stealth_profile="stealth",
    )


def _fake_bundle(loop_run_returns: str = "done") -> MagicMock:
    bundle = MagicMock()
    bundle.loop = MagicMock()
    bundle.loop.run.return_value = loop_run_returns
    bundle.vault_dir = Path("/tmp/fake-vault")
    bundle.sandbox = MagicMock()
    return bundle


def test_start_returns_engagement_id_and_calls_builder(tmp_path: Path) -> None:
    bundle = _fake_bundle()
    done = threading.Event()

    def signal_done(_msg: str) -> str:
        done.set()
        return "done"

    bundle.loop.run.side_effect = signal_done

    builder = MagicMock(return_value=bundle)
    manager = EngagementManager(engagements_dir=tmp_path, builder=builder)
    events: list[dict[str, Any]] = []

    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="do a recon",
        ),
        publisher=events.append,
    )
    assert len(eid) == 8

    assert done.wait(timeout=2.0)
    running = manager.get(eid)
    assert running is not None
    running.thread.join(timeout=2.0)

    builder.assert_called_once()
    call = builder.call_args
    assert call.kwargs["provider"] == "kimi-code"
    assert call.kwargs["api_key"] == "sk-fake"
    assert call.kwargs["engagements_dir"] == tmp_path
    assert call.kwargs["max_steps"] == 30


def test_image_pull_progress_published_as_events(tmp_path: Path) -> None:
    """When the builder pulls the Kali image, its progress callback must
    translate docker pull events into `sandbox.image_pull` events on the
    publisher so /run can show a download bar."""
    bundle = _fake_bundle()

    def builder(*_a: Any, **kw: Any) -> MagicMock:
        cb = kw.get("image_pull_cb")
        if cb is not None:
            cb({
                "status": "Downloading",
                "id": "layer123",
                "progressDetail": {"current": 5, "total": 10},
            })
        return bundle

    events: list[dict[str, Any]] = []
    manager = EngagementManager(engagements_dir=tmp_path, builder=builder)
    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="x",
        ),
        publisher=events.append,
    )
    manager.get(eid).thread.join(timeout=2.0)  # type: ignore[union-attr]

    pull = [e for e in events if e["type"] == "sandbox.image_pull"]
    assert pull, "no sandbox.image_pull event was published"
    assert pull[0]["id"] == eid
    assert pull[0]["status"] == "Downloading"
    assert pull[0]["layer"] == "layer123"


def test_publishes_starting_ready_done_lifecycle(tmp_path: Path) -> None:
    bundle = _fake_bundle()
    events: list[dict[str, Any]] = []
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )

    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="x",
        ),
        publisher=events.append,
    )
    manager.get(eid).thread.join(timeout=2.0)  # type: ignore[union-attr]

    kinds = [e["type"] for e in events]
    assert kinds[0] == "engagement.starting"
    assert "engagement.ready" in kinds
    assert kinds[-1] == "engagement.done"
    ready = next(e for e in events if e["type"] == "engagement.ready")
    assert ready["vault_dir"] == "/tmp/fake-vault"


def test_loop_on_event_is_wired_to_publisher(tmp_path: Path) -> None:
    """When the AgentLoop fires on_event from inside its run loop, the
    event must reach the publisher (because the worker has assigned
    bundle.loop.on_event = publisher before calling loop.run)."""
    bundle = _fake_bundle()

    def loop_run(_msg: str) -> str:
        bundle.loop.on_event({"type": "tool.call", "name": "recon"})
        return "ok"

    bundle.loop.run.side_effect = loop_run

    events: list[dict[str, Any]] = []
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )
    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="x",
        ),
        publisher=events.append,
    )
    running = manager.get(eid)
    assert running is not None
    running.thread.join(timeout=2.0)
    assert any(e.get("type") == "tool.call" for e in events)


def test_builder_failure_emits_failed_event(tmp_path: Path) -> None:
    def boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("docker missing")

    events: list[dict[str, Any]] = []
    manager = EngagementManager(engagements_dir=tmp_path, builder=boom)
    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="x",
        ),
        publisher=events.append,
    )
    manager.get(eid).thread.join(timeout=2.0)  # type: ignore[union-attr]

    fail = next(e for e in events if e["type"] == "engagement.failed")
    assert fail["error"] == "docker missing"
    assert fail["error_type"] == "RuntimeError"


def test_loop_run_receives_bootstrap_message_not_raw_task(
    tmp_path: Path,
) -> None:
    """The worker must wrap the operator task with build_bootstrap_message
    so the agent sees target / scope / profile / budget — not just the
    bare instruction. Regression: the web spawn passed
    ``request.operator_task`` raw to ``loop.run``, so the agent had no
    target in its first message and stopped to ask the operator for one
    (observed on engagement fff8e66e: vault empty, "donne-moi l'IP")."""
    bundle = _fake_bundle()
    captured: list[str] = []

    def capture(msg: str) -> str:
        captured.append(msg)
        return "done"

    bundle.loop.run.side_effect = capture

    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )
    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="pwn the box",
        ),
        publisher=lambda _e: None,
    )
    manager.get(eid).thread.join(timeout=2.0)  # type: ignore[union-attr]

    assert len(captured) == 1
    msg = captured[0]
    assert "# Engagement bootstrap" in msg  # full wrapper, not raw task
    assert "test.example.com" in msg  # target/scope injected
    assert "pwn the box" in msg  # operator instruction still present


def test_sandbox_stopped_in_finally(tmp_path: Path) -> None:
    bundle = _fake_bundle()
    bundle.loop.run.side_effect = RuntimeError("loop crashed mid-run")
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )
    events: list[dict[str, Any]] = []
    eid = manager.start(
        EngagementSpawnRequest(
            cfg=_cfg(),
            provider="kimi-code",
            api_key="sk-fake",
            operator_task="x",
        ),
        publisher=events.append,
    )
    manager.get(eid).thread.join(timeout=2.0)  # type: ignore[union-attr]
    bundle.sandbox.stop.assert_called_once()
