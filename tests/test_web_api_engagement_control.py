"""Tests for the engagement control routes: stop / pause / resume.

These routes drive the cooperative cancellation flags on the running
AgentLoop (covered separately in test_loop_pause_stop.py). Here we just
verify the HTTP plumbing: routes resolve, manager.get is consulted,
loop methods are invoked, and the response shape is stable for the UI."""
from pathlib import Path
from typing import Any, cast
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app
from hellhound.web.api.engagement_manager import RunningEngagement


def _client(tmp_path: Path) -> TestClient:
    return TestClient(create_app(
        uploads_dir=tmp_path / "uploads",
        engagements_dir=tmp_path / "engagements",
        bench_runs_dir=tmp_path / "bench-runs",
    ))


def _inject(client: TestClient, running: RunningEngagement) -> MagicMock:
    """Splice a fake RunningEngagement into the manager so the control
    routes can resolve it without going through the real spawn path.

    Returns the mocked loop so callers can set up side_effects / read
    .assert_called_once. We cast through Any to bypass mypy on the
    ASGI app type — Starlette's `app.state` is the right attribute
    at runtime even if the type stub doesn't expose it."""
    cast(Any, client.app).state.engagement_manager._running[running.id] = running
    return cast(MagicMock, running.bundle.loop if running.bundle else None)


def _make_running(*, with_bundle: bool = True) -> RunningEngagement:
    """Build a RunningEngagement that has a usable .bundle.loop with
    mocked stop / pause / resume methods so we can assert the route
    invoked them."""
    running = RunningEngagement(
        id="eng-001",
        thread=MagicMock(),
        state="running" if with_bundle else "starting",
    )
    if with_bundle:
        bundle = MagicMock()
        bundle.loop.is_paused = False
        bundle.loop.is_stop_requested = False
        running.bundle = bundle
    return running


# --- 404 when the engagement doesn't exist --------------------------------


def test_stop_returns_404_for_unknown_engagement(tmp_path: Path) -> None:
    client = _client(tmp_path)
    resp = client.post("/api/engagements/does-not-exist/stop")
    assert resp.status_code == 404


def test_pause_returns_404_for_unknown_engagement(tmp_path: Path) -> None:
    client = _client(tmp_path)
    resp = client.post("/api/engagements/does-not-exist/pause")
    assert resp.status_code == 404


def test_resume_returns_404_for_unknown_engagement(tmp_path: Path) -> None:
    client = _client(tmp_path)
    resp = client.post("/api/engagements/does-not-exist/resume")
    assert resp.status_code == 404


# --- 409 when the engagement hasn't built its loop yet --------------------


def test_stop_returns_409_when_bundle_not_built(tmp_path: Path) -> None:
    client = _client(tmp_path)
    running = _make_running(with_bundle=False)
    _inject(client, running)

    resp = client.post(f"/api/engagements/{running.id}/stop")

    assert resp.status_code == 409
    assert "not yet running" in resp.json()["detail"]


# --- Happy paths: stop / pause / resume invoke the right loop method ------


def test_stop_invokes_loop_request_stop(tmp_path: Path) -> None:
    client = _client(tmp_path)
    running = _make_running()
    loop = _inject(client, running)

    resp = client.post(f"/api/engagements/{running.id}/stop")

    assert resp.status_code == 200
    loop.request_stop.assert_called_once()
    body = resp.json()
    assert body["engagement_id"] == running.id
    assert body["action"] == "stop"
    assert "is_paused" in body
    assert "is_stop_requested" in body


def test_pause_invokes_loop_request_pause(tmp_path: Path) -> None:
    client = _client(tmp_path)
    running = _make_running()
    loop = _inject(client, running)

    resp = client.post(f"/api/engagements/{running.id}/pause")

    assert resp.status_code == 200
    loop.request_pause.assert_called_once()
    assert resp.json()["action"] == "pause"


def test_resume_invokes_loop_resume(tmp_path: Path) -> None:
    client = _client(tmp_path)
    running = _make_running()
    loop = _inject(client, running)

    resp = client.post(f"/api/engagements/{running.id}/resume")

    assert resp.status_code == 200
    loop.resume.assert_called_once()
    assert resp.json()["action"] == "resume"


# --- Response payload reflects current loop flag state --------------------


def test_response_includes_current_pause_and_stop_flag_state(tmp_path: Path) -> None:
    """After invoking pause, the response should show is_paused True so
    the UI can update without polling /status."""
    client = _client(tmp_path)
    running = _make_running()
    loop = _inject(client, running)
    def _apply_pause() -> None:
        loop.is_paused = True
    loop.request_pause.side_effect = _apply_pause

    resp = client.post(f"/api/engagements/{running.id}/pause")

    assert resp.status_code == 200
    assert resp.json()["is_paused"] is True
