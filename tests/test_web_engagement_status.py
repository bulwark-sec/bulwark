"""GET /api/engagements/{id}/status — UI polling endpoint."""

import threading
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from hellhound.config import (
    Authorization,
    Egress,
    Engagement,
    Scope,
    ScopeConfig,
)
from hellhound.web.api.app import create_app
from hellhound.web.api.engagement_manager import (
    EngagementManager,
    EngagementSpawnRequest,
)


def _cfg() -> ScopeConfig:
    return ScopeConfig(
        engagement=Engagement(client="x", date=date(2026, 5, 13)),
        authorization=Authorization(
            hash="sha256:" + "a" * 64, signed_pdf="/tmp/x.pdf"
        ),
        scope=Scope(domains=["x.example"], ips=[], excluded=[]),
        egress=Egress(provider="host-direct", expected_ip="1.2.3.4"),
        budget_usd=5.0,
        stealth_profile="stealth",
    )


def _spawn() -> EngagementSpawnRequest:
    return EngagementSpawnRequest(
        cfg=_cfg(),
        provider="kimi-code",
        api_key="sk-fake",
        operator_task="x",
    )


def _fake_bundle() -> MagicMock:
    bundle = MagicMock()
    bundle.vault_dir = Path("/tmp/fake-vault")
    bundle.loop.run.return_value = "ok"
    return bundle


def test_status_for_unknown_id_returns_404(tmp_path: Path) -> None:
    app = create_app(engagements_dir=tmp_path)
    resp = TestClient(app).get("/api/engagements/nope1234/status")
    assert resp.status_code == 404


def test_status_after_start_returns_running_state(tmp_path: Path) -> None:
    """Long-running loop: status should report 'running' (after ready
    but before the run() call completes)."""
    ready_event = threading.Event()
    release_event = threading.Event()

    bundle = _fake_bundle()

    def slow_run(_msg: str) -> str:
        ready_event.set()  # signal that we entered run()
        release_event.wait(timeout=5.0)
        return "ok"

    bundle.loop.run.side_effect = slow_run

    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )
    app = create_app(engagements_dir=tmp_path, engagement_manager=manager)
    with TestClient(app) as client:
        eid = manager.start(_spawn(), publisher=lambda _e: None)
        assert ready_event.wait(timeout=3.0)

        resp = client.get(f"/api/engagements/{eid}/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["id"] == eid
        assert body["state"] == "running"
        assert body["vault_dir"] == "/tmp/fake-vault"
        assert "started_at" in body

        release_event.set()
    manager.get(eid).thread.join(timeout=3.0)  # type: ignore[union-attr]


def test_status_after_completion_returns_done(tmp_path: Path) -> None:
    bundle = _fake_bundle()
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=lambda *_a, **_kw: bundle
    )
    app = create_app(engagements_dir=tmp_path, engagement_manager=manager)
    with TestClient(app) as client:
        eid = manager.start(_spawn(), publisher=lambda _e: None)
        manager.get(eid).thread.join(timeout=3.0)  # type: ignore[union-attr]
        resp = client.get(f"/api/engagements/{eid}/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["state"] == "done"
        assert "finished_at" in body


def test_status_after_failure_returns_failed_with_error(tmp_path: Path) -> None:
    def boom(*_a: Any, **_kw: Any) -> Any:
        raise RuntimeError("docker missing")

    manager = EngagementManager(engagements_dir=tmp_path, builder=boom)
    app = create_app(engagements_dir=tmp_path, engagement_manager=manager)
    with TestClient(app) as client:
        eid = manager.start(_spawn(), publisher=lambda _e: None)
        manager.get(eid).thread.join(timeout=3.0)  # type: ignore[union-attr]
        resp = client.get(f"/api/engagements/{eid}/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["state"] == "failed"
        assert body["error"] == "docker missing"
        assert body["error_type"] == "RuntimeError"
