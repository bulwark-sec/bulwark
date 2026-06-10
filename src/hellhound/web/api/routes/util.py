"""Small utility routes: exit IP probe + Docker preflight for the Config form."""

from fastapi import APIRouter, HTTPException

from hellhound.exit_ip import detect_exit_ip
from hellhound.sandbox.docker_sandbox import docker_status

router = APIRouter(prefix="/api/util", tags=["util"])


@router.get("/exit-ip")
def get_exit_ip() -> dict[str, str]:
    ip = detect_exit_ip()
    if ip is None:
        raise HTTPException(
            status_code=503,
            detail="ipify unreachable — type the egress IP manually",
        )
    return {"ip": ip}


@router.get("/docker-status")
def get_docker_status() -> dict[str, object]:
    """Probe the Docker daemon so the Config page can warn before the operator
    fills the engagement form. A down daemon is an advisory state (200 + reason),
    not an HTTP error — the UI renders it as a banner."""
    status = docker_status()
    return {"ok": status.ok, "reason": status.reason}
