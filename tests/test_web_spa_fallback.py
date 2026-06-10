"""SPA fallback — serve the built React frontend for non-API paths."""

from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def _seed_dist(tmp_path: Path) -> Path:
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "index.html").write_text("<!doctype html><body>BULWARK</body>")
    (dist / "assets").mkdir()
    (dist / "assets" / "index.css").write_text("body { background: #0a0a0a; }")
    return dist


def test_root_serves_index_html(tmp_path: Path) -> None:
    dist = _seed_dist(tmp_path)
    app = create_app(ui_dist_dir=dist)
    resp = TestClient(app).get("/")
    assert resp.status_code == 200
    assert "BULWARK" in resp.text


def test_static_asset_is_served(tmp_path: Path) -> None:
    dist = _seed_dist(tmp_path)
    app = create_app(ui_dist_dir=dist)
    resp = TestClient(app).get("/assets/index.css")
    assert resp.status_code == 200
    assert "#0a0a0a" in resp.text


def test_client_route_falls_back_to_index_html(tmp_path: Path) -> None:
    """React Router uses BrowserRouter — direct URLs like /config must
    serve the SPA shell so the client-side router can take over."""
    dist = _seed_dist(tmp_path)
    app = create_app(ui_dist_dir=dist)
    for path in ("/config", "/run", "/vault", "/bench"):
        resp = TestClient(app).get(path)
        assert resp.status_code == 200, path
        assert "BULWARK" in resp.text


def test_missing_dist_returns_helpful_404(tmp_path: Path) -> None:
    app = create_app(ui_dist_dir=tmp_path / "nope")
    resp = TestClient(app).get("/")
    assert resp.status_code == 404
    assert "build_frontend.sh" in resp.json()["detail"]


def test_default_ui_dist_dir_is_packaged_static() -> None:
    """With no explicit ui_dist_dir, create_app() resolves the frontend to
    the `static/` dir shipped inside the installed `hellhound.web` package —
    so `hellhound run` serves the UI regardless of the operator's cwd
    (uvicorn calls the factory with no arguments)."""
    import hellhound.web

    app = create_app()
    expected = Path(hellhound.web.__file__).resolve().parent / "static"
    assert app.state.ui_dist_dir == expected


def test_unmatched_api_path_returns_404_not_index(tmp_path: Path) -> None:
    dist = _seed_dist(tmp_path)
    app = create_app(ui_dist_dir=dist)
    resp = TestClient(app).get("/api/not-a-real-route")
    assert resp.status_code == 404
    assert "BULWARK" not in resp.text


def test_api_health_still_routes_to_health_endpoint(tmp_path: Path) -> None:
    """SPA catch-all must not shadow real API routes."""
    dist = _seed_dist(tmp_path)
    app = create_app(ui_dist_dir=dist)
    resp = TestClient(app).get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
