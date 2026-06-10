"""POST /api/engagements/start — full payload validation + manager handoff."""

from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app
from hellhound.web.api.engagement_manager import EngagementManager

_SHA256 = "sha256:" + "a" * 64


def _full_payload() -> dict[str, Any]:
    return {
        "target": "10.10.10.42",
        "auth_pdf": "/tmp/fake.pdf",
        "auth_pdf_sha256": _SHA256,
        "expected_ip": "203.0.113.1",
        "budget": 5.0,
        "stealth_profile": "stealth",
        "provider": "kimi-code",
        "api_key": "sk-fake",
        "operator_task": "perform a recon on the target",
    }


def _app_with_fake_manager(
    tmp_path: Any,
) -> tuple[Any, MagicMock]:
    manager = MagicMock(spec=EngagementManager)
    manager.start.return_value = "abc12345"
    manager.engagements_dir = tmp_path
    app = create_app(engagement_manager=manager, engagements_dir=tmp_path)
    return app, manager


def test_start_returns_202_with_engagement_id(tmp_path: Any) -> None:
    app, _manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        resp = client.post("/api/engagements/start", json=_full_payload())
    assert resp.status_code == 202
    body = resp.json()
    assert body["engagement_id"] == "abc12345"
    assert "engagements_dir" in body


def test_start_calls_manager_with_spawn_request(tmp_path: Any) -> None:
    app, manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        client.post("/api/engagements/start", json=_full_payload())
    manager.start.assert_called_once()
    spawn = manager.start.call_args.args[0]
    assert spawn.provider == "kimi-code"
    assert spawn.api_key == "sk-fake"
    assert spawn.operator_task == "perform a recon on the target"
    assert spawn.cfg.budget_usd == 5.0


def test_start_rejects_missing_provider(tmp_path: Any) -> None:
    app, _manager = _app_with_fake_manager(tmp_path)
    payload = _full_payload()
    del payload["provider"]
    with TestClient(app) as client:
        resp = client.post("/api/engagements/start", json=payload)
    assert resp.status_code == 422
    assert any(err["loc"][-1] == "provider" for err in resp.json()["errors"])


def test_start_accepts_blank_api_key_for_claude_oauth_fallback(
    tmp_path: Any,
) -> None:
    """api_key is no longer required at the route layer — Claude provider
    falls back to OAuth from ~/.claude/.credentials.json (subscription
    billing). Other providers raise inside build_llm_client at run time
    and surface as engagement.failed, NOT as a 422 at the API layer."""
    app, manager = _app_with_fake_manager(tmp_path)
    payload = _full_payload()
    payload["api_key"] = ""
    with TestClient(app) as client:
        resp = client.post("/api/engagements/start", json=payload)
    assert resp.status_code == 202
    spawn = manager.start.call_args.args[0]
    # Blank string preserved through to the spawn request — ClaudeClient
    # treats "" the same as None and tries OAuth.
    assert spawn.api_key == ""


def test_start_rejects_missing_operator_task(tmp_path: Any) -> None:
    app, _manager = _app_with_fake_manager(tmp_path)
    payload = _full_payload()
    del payload["operator_task"]
    with TestClient(app) as client:
        resp = client.post("/api/engagements/start", json=payload)
    assert resp.status_code == 422


def test_start_propagates_pydantic_scope_errors(tmp_path: Any) -> None:
    app, _manager = _app_with_fake_manager(tmp_path)
    payload = _full_payload()
    payload["budget"] = -1.0
    with TestClient(app) as client:
        resp = client.post("/api/engagements/start", json=payload)
    assert resp.status_code == 422
    assert any(err["loc"][-1] == "budget_usd" for err in resp.json()["errors"])


def test_start_falls_back_to_env_key_when_blank(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A blank api_key for a keyed provider falls back to the env var the
    Settings store injects at boot — so the operator sets the LLM key once
    on /settings instead of re-typing it in /config every run."""
    app, manager = _app_with_fake_manager(tmp_path)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "env-claude-key")
    payload = _full_payload()
    payload["provider"] = "claude"
    payload["api_key"] = ""
    with TestClient(app) as client:
        client.post("/api/engagements/start", json=payload)
    spawn = manager.start.call_args.args[0]
    assert spawn.api_key == "env-claude-key"


def test_start_passes_publisher_from_app_state(tmp_path: Any) -> None:
    app, manager = _app_with_fake_manager(tmp_path)
    with TestClient(app) as client:
        client.post("/api/engagements/start", json=_full_payload())
    kw = manager.start.call_args.kwargs
    assert "publisher" in kw
    # publisher is the EventBusPublisher instance — it's callable
    assert callable(kw["publisher"])
