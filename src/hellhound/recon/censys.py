"""Censys recon client — passive host intelligence via the Censys Search API.

Same contract as ``recon/shodan.py``: pure httpx wrappers, fail soft,
never raise. Opt-in via ``CENSYS_API_ID`` + ``CENSYS_API_SECRET`` (HTTP
basic auth). Censys is queried INSTEAD of the target (zero-touch passive
recon) — its own scanners already mapped the host's services + software.
"""
import os
from dataclasses import dataclass
from typing import Any

import httpx

_HOST_URL = "https://search.censys.io/api/v2/hosts/{ip}"


@dataclass(frozen=True)
class CensysService:
    """One service Censys observed on a host."""

    port: int
    transport: str
    service_name: str
    product: str
    version: str
    banner: str


@dataclass(frozen=True)
class CensysHost:
    """Aggregated Censys view of one IP."""

    ip: str
    names: list[str]
    asn_org: str
    services: list[CensysService]


def is_censys_configured() -> bool:
    """True iff both ``CENSYS_API_ID`` and ``CENSYS_API_SECRET`` are set."""
    return bool(os.environ.get("CENSYS_API_ID")) and bool(
        os.environ.get("CENSYS_API_SECRET"),
    )


def censys_host_lookup(
    ip: str, *, api_id: str, api_secret: str, timeout: float = 10.0,
) -> CensysHost | None:
    """Return Censys' view of ``ip`` (ports, software, banners) or None.

    None when Censys has no record (404), on any non-200, on a network
    error, or on malformed JSON.
    """
    try:
        resp = httpx.get(
            _HOST_URL.format(ip=ip),
            auth=(api_id, api_secret),
            headers={"Accept": "application/json", "User-Agent": "hellhound"},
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
    result = raw.get("result")
    if not isinstance(result, dict):
        return None
    return _parse_host(ip, result)


def _parse_host(ip: str, result: dict[str, Any]) -> CensysHost:
    services: list[CensysService] = []
    raw_services = result.get("services")
    if isinstance(raw_services, list):
        for svc in raw_services:
            if not isinstance(svc, dict):
                continue
            port = svc.get("port")
            if not isinstance(port, int):
                continue
            product, version = "", ""
            software = svc.get("software")
            if isinstance(software, list) and software and isinstance(software[0], dict):
                product = str(software[0].get("product") or "")
                version = str(software[0].get("version") or "")
            services.append(CensysService(
                port=port,
                transport=str(svc.get("transport_protocol") or "TCP").lower(),
                service_name=str(svc.get("service_name") or ""),
                product=product,
                version=version,
                banner=str(svc.get("banner") or "").strip(),
            ))
    names: list[str] = []
    dns = result.get("dns")
    if isinstance(dns, dict) and isinstance(dns.get("names"), list):
        names = [str(n) for n in dns["names"]]
    asn_org = ""
    asn = result.get("autonomous_system")
    if isinstance(asn, dict):
        asn_org = str(asn.get("name") or "")
    ip_str = result.get("ip")
    return CensysHost(
        ip=str(ip_str) if isinstance(ip_str, str) and ip_str else ip,
        names=names,
        asn_org=asn_org,
        services=sorted(services, key=lambda s: s.port),
    )
