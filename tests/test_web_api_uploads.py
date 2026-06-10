"""Upload routes: multipart PDF in -> {path, sha256} out."""

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app

_MIN_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj <<>> endobj\n"
    b"trailer <<>>\n"
    b"%%EOF\n"
)


def test_upload_pdf_returns_path_and_sha(tmp_path: Path) -> None:
    app = create_app(uploads_dir=tmp_path)
    client = TestClient(app)
    resp = client.post(
        "/api/uploads/pdf",
        files={"file": ("auth.pdf", _MIN_PDF, "application/pdf")},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["sha256"] == f"sha256:{hashlib.sha256(_MIN_PDF).hexdigest()}"
    assert Path(body["path"]).exists()
    assert Path(body["path"]).read_bytes() == _MIN_PDF


def test_upload_pdf_is_idempotent_for_same_content(tmp_path: Path) -> None:
    app = create_app(uploads_dir=tmp_path)
    client = TestClient(app)
    files = {"file": ("auth.pdf", _MIN_PDF, "application/pdf")}
    a = client.post("/api/uploads/pdf", files=files).json()
    files = {"file": ("auth.pdf", _MIN_PDF, "application/pdf")}
    b = client.post("/api/uploads/pdf", files=files).json()
    assert a["sha256"] == b["sha256"]
    assert a["path"] == b["path"]


def test_upload_pdf_rejects_non_pdf_payload(tmp_path: Path) -> None:
    app = create_app(uploads_dir=tmp_path)
    client = TestClient(app)
    resp = client.post(
        "/api/uploads/pdf",
        files={"file": ("not.pdf", b"hello world", "application/pdf")},
    )
    assert resp.status_code == 415
    assert "PDF" in resp.json()["detail"]


def test_upload_pdf_writes_to_configured_directory(tmp_path: Path) -> None:
    custom = tmp_path / "custom-uploads"
    app = create_app(uploads_dir=custom)
    client = TestClient(app)
    resp = client.post(
        "/api/uploads/pdf",
        files={"file": ("auth.pdf", _MIN_PDF, "application/pdf")},
    )
    assert resp.status_code == 200
    stored = Path(resp.json()["path"])
    assert stored.parent == custom


# --- .ovpn upload (VPN sidecar) ----------------------------------------

_MIN_OVPN = (
    b"client\n"
    b"dev tun\n"
    b"proto udp\n"
    b"remote vpn.htb 1337\n"
    b"<ca>\n-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----\n</ca>\n"
)


def test_upload_ovpn_returns_path_and_stores_bytes(tmp_path: Path) -> None:
    app = create_app(uploads_dir=tmp_path)
    client = TestClient(app)
    resp = client.post(
        "/api/uploads/ovpn",
        files={"file": ("lab.ovpn", _MIN_OVPN, "application/octet-stream")},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert Path(body["path"]).exists()
    assert Path(body["path"]).read_bytes() == _MIN_OVPN
    # Secret: the config contents are NOT echoed back.
    assert "BEGIN CERTIFICATE" not in resp.text


def test_upload_ovpn_rejects_non_vpn_config(tmp_path: Path) -> None:
    app = create_app(uploads_dir=tmp_path)
    client = TestClient(app)
    resp = client.post(
        "/api/uploads/ovpn",
        files={"file": ("not.ovpn", b"just some text, no directives", "text/plain")},
    )
    assert resp.status_code == 415
    assert "OpenVPN" in resp.json()["detail"]
