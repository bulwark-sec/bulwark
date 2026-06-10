"""File upload routes. Currently the only payload is the engagement's
authorization PDF — content-addressed by sha256 so reuploading the same
file is idempotent and doesn't duplicate storage."""

import hashlib

from fastapi import APIRouter, HTTPException, Request, UploadFile

router = APIRouter(prefix="/api/uploads", tags=["uploads"])


@router.post("/pdf")
async def upload_pdf(file: UploadFile, request: Request) -> dict[str, str]:
    content = await file.read()
    if not content.startswith(b"%PDF-"):
        raise HTTPException(
            status_code=415,
            detail="payload is not a PDF (missing %PDF- header)",
        )

    digest = hashlib.sha256(content).hexdigest()
    uploads_dir = request.app.state.uploads_dir
    uploads_dir.mkdir(parents=True, exist_ok=True)
    dest = uploads_dir / f"{digest[:16]}.pdf"
    dest.write_bytes(content)
    return {"path": str(dest), "sha256": f"sha256:{digest}"}


@router.post("/ovpn")
async def upload_ovpn(file: UploadFile, request: Request) -> dict[str, str]:
    """Store an OpenVPN config for an engagement; returns its path for
    `vpn_ovpn`. build_engagement starts a VpnSidecar from it so the sandbox
    is reachable by VPN targets (callbacks). Content-addressed = idempotent.
    Secret: the file holds embedded certs/keys — never echoed or logged."""
    content = await file.read()
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=415, detail="payload is not a text .ovpn config"
        ) from exc
    # Light sanity check — a real OpenVPN client config carries a `remote`
    # directive and a `dev tun`/`dev tap` line. Forgiving on the rest.
    if "remote " not in text or ("dev tun" not in text and "dev tap" not in text):
        raise HTTPException(
            status_code=415,
            detail="not an OpenVPN client config (missing 'remote' / 'dev tun')",
        )

    digest = hashlib.sha256(content).hexdigest()
    uploads_dir = request.app.state.uploads_dir
    uploads_dir.mkdir(parents=True, exist_ok=True)
    dest = uploads_dir / f"{digest[:16]}.ovpn"
    dest.write_bytes(content)
    return {"path": str(dest)}
