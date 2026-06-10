"""Watch-mode scanner — lightweight external recon, no Docker / no LLM.

The pipeline is deliberately boring so the cost per run stays at $0:
  1. Subdomain discovery via crt.sh (free, no API key).
  2. TCP connect probe for a curated DEFAULT_PORTS list.
  3. HTTP HEAD on web-ish ports to grab a Server / X-Powered-By banner.

Each step degrades to "no signal" on errors; the caller composes them
into a Baseline. Real network IO is exercised when the operator runs
`hellhound watch <target>`; tests mock socket + httpx.
"""
from __future__ import annotations

import socket
from datetime import UTC, datetime

import httpx

from hellhound.watch.baseline import Baseline

# Curated port list — covers SSH, web stack, common DBs, k8s defaults,
# Elasticsearch / Redis / Mongo (all classic exposed-by-mistake services).
DEFAULT_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 80, 110, 143, 443, 445,
    993, 995, 1433, 3306, 3389, 5432, 5984, 6379,
    8080, 8443, 9200, 9300, 27017,
)

# Ports where an HTTP HEAD has a chance of returning a useful banner.
_WEB_PORTS: frozenset[int] = frozenset({80, 443, 8080, 8443, 8888, 5000, 7000})

# crt.sh — Certificate Transparency search. Free, no key, rate-limited
# but fine for a daily watch.
_CRTSH_URL = "https://crt.sh/?q=%25.{domain}&output=json"


def probe_port(host: str, port: int, *, timeout: float) -> bool:
    """Return True if a TCP connect to (host, port) succeeds within
    ``timeout`` seconds. Any error → False; never raises."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (ConnectionRefusedError, TimeoutError, OSError):
        return False


def http_banner(host: str, port: int, *, timeout: float) -> str | None:
    """HEAD ``http(s)://host:port/`` and return Server or X-Powered-By.

    Returns None on network errors and when neither header is present.
    Caller decides whether to call this — typically only for web ports.
    """
    scheme = "https" if port in (443, 8443) else "http"
    url = f"{scheme}://{host}:{port}/"
    try:
        resp = httpx.head(url, timeout=timeout, follow_redirects=True)
    except httpx.RequestError:
        return None
    server = resp.headers.get("Server")
    if server:
        return str(server)
    powered = resp.headers.get("X-Powered-By")
    if powered:
        return str(powered)
    return None


def discover_subdomains_via_crtsh(domain: str, *, timeout: float) -> list[str]:
    """Query crt.sh for certs covering ``*.domain`` and extract subdomains.

    Wildcards (``*.example.com``) are skipped; case is normalized; the
    apex domain is kept if present. Returns sorted unique list. Failures
    (network, non-200, bad JSON) → empty list, never raises.
    """
    url = _CRTSH_URL.format(domain=domain)
    try:
        resp = httpx.get(url, timeout=timeout)
    except httpx.RequestError:
        return []
    if resp.status_code != 200:
        return []
    try:
        entries = resp.json()
    except (ValueError, TypeError):
        return []
    if not isinstance(entries, list):
        return []

    out: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        names = entry.get("name_value") or ""
        if not isinstance(names, str):
            continue
        for name in names.split("\n"):
            normalized = name.strip().lower()
            if not normalized or normalized.startswith("*"):
                continue
            out.add(normalized)
    return sorted(out)


def scan_target(
    target: str,
    *,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = 2.0,
) -> Baseline:
    """One full recon pass on ``target``: subdomain discovery → per-host
    port probe → web banner grab. Returns the assembled Baseline.

    ``timeout`` applies per individual TCP / HTTP attempt; total scan time
    is roughly proportional to (n_hosts * n_ports * timeout) in the worst
    case. The caller should pick a timeout consistent with the operator's
    nightly window.
    """
    subdomains = discover_subdomains_via_crtsh(target, timeout=max(timeout, 5.0))
    # Apex is always interesting even if crt.sh didn't return it explicitly.
    hosts: list[str] = sorted({target, *subdomains})

    open_ports: dict[str, list[int]] = {}
    banners: dict[str, str] = {}
    for host in hosts:
        host_open: list[int] = []
        for port in ports:
            if probe_port(host, port, timeout=timeout):
                host_open.append(port)
        if host_open:
            open_ports[host] = sorted(host_open)
            for port in host_open:
                if port in _WEB_PORTS:
                    banner = http_banner(host, port, timeout=timeout)
                    if banner:
                        banners[f"{host}:{port}"] = banner

    return Baseline(
        target=target,
        captured_at=datetime.now(tz=UTC),
        # `subdomains` lists every hostname we scanned, apex included, so
        # the operator can read the file and see what was actually probed.
        subdomains=hosts,
        open_ports=open_ports,
        banners=banners,
    )
