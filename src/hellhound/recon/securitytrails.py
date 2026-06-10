"""SecurityTrails recon client — passive subdomain enumeration.

Same contract as the other recon clients: pure httpx wrapper, fails soft,
never raises. Opt-in via ``SECURITYTRAILS_API_KEY`` (sent in the ``apikey``
header). SecurityTrails returns historical/passive DNS data — subdomains
it has seen — without ever touching the target.
"""
import os
import re

import httpx

_SUBDOMAINS_URL = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"
_SCHEME_RX = re.compile(r"^[a-zA-Z]+://")


def is_securitytrails_configured() -> bool:
    """True iff ``SECURITYTRAILS_API_KEY`` is set."""
    return bool(os.environ.get("SECURITYTRAILS_API_KEY"))


def normalize_domain(target: str) -> str:
    """Reduce a URL/host to a bare registrable domain (no scheme/port/path)."""
    t = _SCHEME_RX.sub("", target.strip())
    t = t.split("/", 1)[0]
    t = t.split(":", 1)[0]
    return t.lower()


def securitytrails_subdomains(
    domain: str, *, api_key: str, timeout: float = 15.0,
) -> list[str]:
    """Return fully-qualified subdomains of ``domain`` seen by SecurityTrails.

    The API returns bare labels (``["www", "mail"]``); we join them onto
    ``domain`` so callers get ready-to-probe FQDNs. Returns ``[]`` on any
    miss (non-200, network error, malformed JSON) — never raises.
    """
    try:
        resp = httpx.get(
            _SUBDOMAINS_URL.format(domain=domain),
            params={"children_only": "false"},
            headers={"apikey": api_key, "Accept": "application/json"},
            timeout=timeout,
        )
    except httpx.RequestError:
        return []
    if resp.status_code != 200:
        return []
    try:
        raw = resp.json()
    except (ValueError, TypeError):
        return []
    if not isinstance(raw, dict):
        return []
    subs = raw.get("subdomains")
    if not isinstance(subs, list):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for label in subs:
        if not isinstance(label, str) or not label:
            continue
        fqdn = f"{label}.{domain}".lower()
        if fqdn not in seen:
            seen.add(fqdn)
            out.append(fqdn)
    return sorted(out)
