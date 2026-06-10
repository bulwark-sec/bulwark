"""POST /api/engagements/demo — scripted-replay engagement, no payload."""

from typing import Any
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app
from hellhound.web.api.engagement_manager import EngagementManager


def _app_with_fake_manager(tmp_path: Any) -> tuple[Any, MagicMock]:
    manager = MagicMock(spec=EngagementManager)
    manager.start_demo.return_value = "demo-abc123"
    manager.engagements_dir = tmp_path
    app = create_app(engagement_manager=manager, engagements_dir=tmp_path)
    return app, manager


def test_demo_returns_202_with_engagement_id(tmp_path: Any) -> None:
    app, _manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        resp = client.post("/api/engagements/demo")
    assert resp.status_code == 202
    body = resp.json()
    assert body["engagement_id"] == "demo-abc123"
    assert "engagements_dir" in body


def test_demo_accepts_no_payload(tmp_path: Any) -> None:
    """The demo route must work with an empty POST body — no provider,
    no api key, no scope. That's the whole point."""
    app, _manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        resp = client.post("/api/engagements/demo")
    assert resp.status_code == 202


def test_demo_calls_manager_start_demo(tmp_path: Any) -> None:
    app, manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        client.post("/api/engagements/demo")
    manager.start_demo.assert_called_once()
    kw = manager.start_demo.call_args.kwargs
    assert "publisher" in kw
    assert callable(kw["publisher"])


def test_demo_does_not_call_regular_start(tmp_path: Any) -> None:
    """Demo path must bypass the real .start() — no scope, no spawn."""
    app, manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        client.post("/api/engagements/demo")
    manager.start.assert_not_called()
