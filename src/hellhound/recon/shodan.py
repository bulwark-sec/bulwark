"""Shodan recon client — passive host intelligence via the Shodan API.

Pure HTTP wrappers (httpx). No vault writes, no orchestration — that is
the ``shodan_lookup`` engine-step's job. Opt-in via the ``SHODAN_API_KEY``
env var; the engine-step skips silently when it is unset so operators
without a Shodan plan pay nothing.

Shodan is queried INSTEAD of the target: it returns what Shodan's own
scanners already saw (open ports, product/version banners, known CVEs),
so this is zero-touch passive recon — no packet ever reaches the target.
Every function fails soft (returns ``None`` / empty, never raises) so a
missing key, a throttle, or a network blip never breaks the agent loop.
"""
import os
from dataclasses import dataclass
from typing import Any

import httpx

_HOST_URL = "https://api.shodan.io/shodan/host/{ip}"
_RESOLVE_URL = "https://api.shodan.io/dns/resolve"


@dataclass(frozen=True)
class ShodanService:
    """One service Shodan observed on a host (one entry of the ``data`` array)."""

    port: int
    transport: str
    product: str
    version: str
    cpe: list[str]
    banner: str


@dataclass(frozen=True)
class ShodanHost:
    """Aggregated Shodan view of one IP — ports, banners, and known CVEs."""

    ip: str
    hostnames: list[str]
    org: str
    os: str
    vulns: list[str]
    services: list[ShodanService]


def is_shodan_configured() -> bool:
    """True iff ``SHODAN_API_KEY`` is set."""
    return bool(os.environ.get("SHODAN_API_KEY"))


def shodan_resolve(hostname: str, *, api_key: str, timeout: float = 10.0) -> str | None:
    """Resolve ``hostname`` to an IP via Shodan's DNS endpoint. None on any miss."""
    try:
        resp = httpx.get(
            _RESOLVE_URL,
            params={"hostnames": hostname, "key": api_key},
            timeout=timeout,
        )
    except httpx.RequestError:
        return None
    if resp.status_code != 200:
        return None
    try:
        raw = resp.json()
    except (ValueError, TypeError):
        return None
    if not isinstance(raw, dict):
        return None
    ip = raw.get(hostname)
    return ip if isinstance(ip, str) and ip else None


def shodan_host_lookup(ip: str, *, api_key: str, timeout: float = 10.0) -> ShodanHost | None:
    """Return Shodan's view of ``ip`` (ports, banners, CVEs) or None.

    None when Shodan has no record (404), on any non-200, on a network
    error, or on malformed JSON — the caller treats None as "nothing to
    materialize" and moves on.
    """
    try:
        resp = httpx.get(
            _HOST_URL.format(ip=ip),
            params={"key": api_key},
            timeout=timeout,
        )
    except httpx.RequestError:
        return None
    if resp.status_code != 200:
        return None
    try:
        raw = resp.json()
    except (ValueError, TypeError):
        return None
    if not isinstance(raw, dict):
        return None
    return _parse_host(ip, raw)


def _parse_host(ip: str, raw: dict[str, Any]) -> ShodanHost:
    services: list[ShodanService] = []
    data = raw.get("data")
    if isinstance(data, list):
        for entry in data:
            if not isinstance(entry, dict):
                continue
            port = entry.get("port")
            if not isinstance(port, int):
                continue
            cpe = entry.get("cpe")
            services.append(ShodanService(
                port=port,
                transport=str(entry.get("transport") or "tcp"),
                product=str(entry.get("product") or ""),
                version=str(entry.get("version") or ""),
                cpe=[str(c) for c in cpe] if isinstance(cpe, list) else [],
                banner=str(entry.get("data") or "").strip(),
            ))
    hostnames = raw.get("hostnames")
    vulns = raw.get("vulns")
    ip_str = raw.get("ip_str")
    return ShodanHost(
        ip=str(ip_str) if isinstance(ip_str, str) and ip_str else ip,
        hostnames=[str(h) for h in hostnames] if isinstance(hostnames, list) else [],
        org=str(raw.get("org") or ""),
        os=str(raw.get("os") or ""),
        vulns=[str(v) for v in vulns] if isinstance(vulns, list) else [],
        services=sorted(services, key=lambda s: s.port),
    )
