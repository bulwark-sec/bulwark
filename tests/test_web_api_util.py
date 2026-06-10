"""Utility routes — exit-ip probe + Docker preflight."""

from unittest.mock import patch

from fastapi.testclient import TestClient

from hellhound.sandbox.docker_sandbox import DockerStatus
from hellhound.web.api.app import create_app


def test_exit_ip_returns_detected_ip() -> None:
    app = create_app()
    with patch("hellhound.web.api.routes.util.detect_exit_ip", return_value="88.125.162.25"):
        resp = TestClient(app).get("/api/util/exit-ip")
    assert resp.status_code == 200
    assert resp.json() == {"ip": "88.125.162.25"}


def test_exit_ip_503_when_probe_fails() -> None:
    app = create_app()
    with patch("hellhound.web.api.routes.util.detect_exit_ip", return_value=None):
        resp = TestClient(app).get("/api/util/exit-ip")
    assert resp.status_code == 503
    assert "ipify" in resp.json()["detail"]


def test_docker_status_ok() -> None:
    app = create_app()
    with patch(
        "hellhound.web.api.routes.util.docker_status",
        return_value=DockerStatus(ok=True, reason=""),
    ):
        resp = TestClient(app).get("/api/util/docker-status")
    assert resp.status_code == 200
    assert resp.json() == {"ok": True, "reason": ""}


def test_docker_status_down_returns_200_with_reason() -> None:
    """A down daemon is an advisory state the UI renders as a banner — not an
    HTTP error. The body carries the actionable reason."""
    app = create_app()
    with patch(
        "hellhound.web.api.routes.util.docker_status",
        return_value=DockerStatus(
            ok=False, reason="docker daemon is not running — start Docker Desktop and retry"
        ),
    ):
        resp = TestClient(app).get("/api/util/docker-status")
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is False
    assert "docker" in body["reason"].lower()
