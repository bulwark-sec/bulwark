"""VirusTotal recon client — passive subdomain + DNS-resolution intel.

httpx wrapper, fails soft, never raises. Opt-in via ``VIRUSTOTAL_API_KEY``
(sent in the ``x-apikey`` header). VT aggregates passive DNS from many
feeds, so its subdomain / resolved-IP view complements SecurityTrails and
gives the host-intel steps (shodan_lookup, censys_lookup) concrete IPs to
chase. Queried instead of the target — zero-touch passive recon.
"""
import os
from typing import Any

import httpx

_BASE = "https://www.virustotal.com/api/v3"


def is_virustotal_configured() -> bool:
    """True iff ``VIRUSTOTAL_API_KEY`` is set."""
    return bool(os.environ.get("VIRUSTOTAL_API_KEY"))


def _get(
    path: str, *, api_key: str, timeout: float, params: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """GET a VT v3 path and return the JSON dict, or None on any failure."""
    try:
        resp = httpx.get(
            f"{_BASE}{path}",
            headers={"x-apikey": api_key, "Accept": "application/json"},
            params=params,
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
    return raw if isinstance(raw, dict) else None


def virustotal_subdomains(domain: str, *, api_key: str, timeout: float = 15.0) -> list[str]:
    """Return subdomain FQDNs VirusTotal has seen for ``domain``. [] on miss."""
    raw = _get(
        f"/domains/{domain}/subdomains",
        api_key=api_key, timeout=timeout, params={"limit": 40},
    )
    if raw is None or not isinstance(raw.get("data"), list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in raw["data"]:
        if not isinstance(item, dict):
            continue
        fqdn = item.get("id")
        if isinstance(fqdn, str) and fqdn and fqdn.lower() not in seen:
            seen.add(fqdn.lower())
            out.append(fqdn.lower())
    return sorted(out)


def virustotal_resolved_ips(domain: str, *, api_key: str, timeout: float = 15.0) -> list[str]:
    """Return the A/AAAA record values from VT's domain report. [] on miss."""
    raw = _get(f"/domains/{domain}", api_key=api_key, timeout=timeout)
    if raw is None or not isinstance(raw.get("data"), dict):
        return []
    attrs = raw["data"].get("attributes")
    if not isinstance(attrs, dict) or not isinstance(attrs.get("last_dns_records"), list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for rec in attrs["last_dns_records"]:
        if not isinstance(rec, dict) or rec.get("type") not in ("A", "AAAA"):
            continue
        val = rec.get("value")
        if isinstance(val, str) and val and val not in seen:
            seen.add(val)
            out.append(val)
    return out
