"""GET /health smoke test for the FastAPI backend skeleton."""

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def test_health_returns_ok() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_health_includes_version() -> None:
    client = TestClient(create_app())
    response = client.get("/health")
    payload = response.json()
    assert "version" in payload
    assert isinstance(payload["version"], str)
    assert payload["version"]
