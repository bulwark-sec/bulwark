"""End-to-end: POST /api/engagements/start drives a real EngagementManager
through a worker thread, and the full lifecycle — plus the AgentLoop's own
events — reaches a connected WebSocket client and the status route.

Only the builder is faked, so Docker, the LLM and the sandbox never run.
Everything else is the real wiring exercised together for the first time:
route -> EngagementManager -> worker thread -> EventBusPublisher ->
EventBus -> WebSocket / status snapshot. The per-component web tests all
mock at least one of those seams; this is the one test that does not.
"""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app
from hellhound.web.api.engagement_manager import EngagementManager

_SHA256 = "sha256:" + "a" * 64


def _payload() -> dict[str, Any]:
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


def _fake_builder(vault_dir: Path) -> Any:
    """A builder that returns a fake EngagementBundle whose loop.run() emits
    one AgentLoop event through loop.on_event (wired to the publisher by the
    worker) before completing — no Docker, no LLM, no sandbox."""

    def builder(*_args: Any, **_kwargs: Any) -> MagicMock:
        bundle = MagicMock()
        bundle.vault_dir = vault_dir
        bundle.sandbox = MagicMock()
        bundle.loop = MagicMock()

        def run(_bootstrap: str) -> str:
            bundle.loop.on_event(
                {"type": "tool.call", "name": "recon", "step": 1}
            )
            return "done"

        bundle.loop.run.side_effect = run
        return bundle

    return builder


def _collect_until_terminal(ws: Any, *, cap: int = 20) -> list[dict[str, Any]]:
    """Receive WS events until an engagement.done / .failed arrives."""
    events: list[dict[str, Any]] = []
    for _ in range(cap):
        event = ws.receive_json()
        events.append(event)
        if event["type"] in ("engagement.done", "engagement.failed"):
            break
    return events


def test_start_to_done_lifecycle_reaches_websocket(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=_fake_builder(vault_dir)
    )
    app = create_app(engagement_manager=manager, engagements_dir=tmp_path)

    with (
        TestClient(app) as client,
        client.websocket_connect("/ws/events") as ws,
    ):
        assert ws.receive_json()["type"] == "subscribed"

        resp = client.post("/api/engagements/start", json=_payload())
        assert resp.status_code == 202
        engagement_id = resp.json()["engagement_id"]

        events = _collect_until_terminal(ws)

    kinds = [e["type"] for e in events]
    assert kinds[0] == "engagement.starting"
    assert "engagement.ready" in kinds
    # the AgentLoop's own event flowed through the same publisher
    assert "tool.call" in kinds
    assert kinds[-1] == "engagement.done"

    # every lifecycle event is tagged with the engagement id from the route
    for event in events:
        if "id" in event:
            assert event["id"] == engagement_id


def test_status_route_reports_done_after_run(tmp_path: Path) -> None:
    vault_dir = tmp_path / "vault"
    vault_dir.mkdir()
    manager = EngagementManager(
        engagements_dir=tmp_path, builder=_fake_builder(vault_dir)
    )
    app = create_app(engagement_manager=manager, engagements_dir=tmp_path)

    with (
        TestClient(app) as client,
        client.websocket_connect("/ws/events") as ws,
    ):
        assert ws.receive_json()["type"] == "subscribed"
        engagement_id = client.post(
            "/api/engagements/start", json=_payload()
        ).json()["engagement_id"]
        # engagement.done is published only after the worker sets state=done,
        # so receiving it means the status snapshot is settled.
        _collect_until_terminal(ws)

        resp = client.get(f"/api/engagements/{engagement_id}/status")

    assert resp.status_code == 200
    status = resp.json()
    assert status["id"] == engagement_id
    assert status["state"] == "done"
    assert status["vault_dir"] == str(vault_dir)
    assert "finished_at" in status
