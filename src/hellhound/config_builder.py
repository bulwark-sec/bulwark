"""Pure builder: dict of form answers -> validated ScopeConfig.

Lives outside ``hellhound.wizard`` so the TUI ConfigScreen can use it
without dragging in questionary. No I/O, no side effects, no questionary
imports — fully testable in isolation.
"""
import ipaddress
import re
from datetime import date
from typing import Any

from hellhound.config import (
    Authorization,
    Egress,
    Engagement,
    Scope,
    ScopeConfig,
)

_HTB_LAB_RANGES = (
    ipaddress.ip_network("10.129.0.0/16"),    # current HTB lab subnet
    ipaddress.ip_network("10.10.10.0/24"),    # starting-point boxes
    ipaddress.ip_network("10.10.11.0/24"),    # season / retired boxes
)


def _is_htb_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True iff `ip` is in one of HTB's lab subnets.

    Used by build_scope_config to auto-enable htb_mode on the resulting
    Scope so the bootstrap message tells the agent to hunt 2 hex flags.
    Production engagements (any other IP / any domain) leave it off."""
    if isinstance(ip, ipaddress.IPv6Address):
        return False
    return any(ip in net for net in _HTB_LAB_RANGES)


def _slugify(value: str) -> str:
    """Lowercase, replace non-alphanumerics with '-', collapse repeats, trim.

    Examples:
        "Juice Shop / Test!" -> "juice-shop-test"
        "Client-2026"        -> "client-2026"

    Returns the empty string when no alphanumeric ASCII chars survive.
    Callers that embed the result in a filesystem path must validate
    non-empty before use.
    """
    lowered = value.lower()
    replaced = re.sub(r"[^a-z0-9]+", "-", lowered)
    return replaced.strip("-")


def build_scope_config(
    answers: dict[str, Any],
    *,
    today: date | None = None,
) -> ScopeConfig:
    """Pure function: dict of form answers -> validated ScopeConfig.

    Routes the ``target`` field to ``scope.domains`` or ``scope.ips`` based
    on parseability via ``ipaddress.ip_address()``. Derives the engagement
    client slug from the target when ``engagement_client`` is not provided.

    The ``today`` argument is exposed for test determinism — production
    callers omit it and get the wall-clock date.

    Pydantic validation runs through ``ScopeConfig.__init__`` — invalid
    inputs raise ``pydantic.ValidationError``.
    """
    target = answers["target"]
    domains: list[str] = []
    ips: list[str] = []
    htb_mode = False
    try:
        ip = ipaddress.ip_address(target)
        prefix = 128 if ip.version == 6 else 32
        ips.append(f"{target}/{prefix}")
        htb_mode = _is_htb_ip(ip)
    except ValueError:
        domains.append(target)

    client = answers.get("engagement_client") or _slugify(target)

    return ScopeConfig(
        engagement=Engagement(
            client=client, date=today if today is not None else date.today()
        ),
        authorization=Authorization(
            hash=answers["auth_pdf_sha256"],
            signed_pdf=answers["auth_pdf"],
        ),
        scope=Scope(
            domains=domains,
            ips=ips,
            excluded=answers.get("excluded", []),
            htb_mode=htb_mode,
            flags_expected=2 if htb_mode else 0,
        ),
        egress=Egress(
            # MVP hardcodes host-direct: alternative egress profiles
            # (VPN-routed, etc.) are deferred. answers["provider"] is the
            # LLM provider, not the egress provider — they share no values.
            provider="host-direct",
            expected_ip=answers["expected_ip"],
        ),
        budget_usd=answers["budget"],
        stealth_profile=answers["stealth_profile"],
        # Optional .ovpn path (from the Setup upload). None/absent = no VPN
        # sidecar; the empty string a blank form field sends is normalised away.
        vpn_config=(answers.get("vpn_ovpn") or None),
    )
