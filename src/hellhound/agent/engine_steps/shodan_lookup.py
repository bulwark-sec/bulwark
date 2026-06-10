"""shodan_lookup — passive host intelligence from Shodan (recon, zero-touch).

Looks a target up in Shodan instead of probing it: Shodan's own scanners
already mapped the open ports, product/version banners, and known CVEs,
so the agent gets a free map of the surface without sending a single
packet to the target. Materializes a Host note, one Service note per
observed port, and surfaces Shodan-reported CVEs as a next_hint for
``cve_lookup``.

Opt-in via ``SHODAN_API_KEY``; skips silently when unset (the AGENTS.md
rule-6 exception for an optional intel source the operator hasn't paid
for — same contract as osint_leak_hunt).
"""
import os
import re
from typing import Literal

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.recon.shodan import (
    ShodanHost,
    ShodanService,
    is_shodan_configured,
    shodan_host_lookup,
    shodan_resolve,
)
from hellhound.vault.schema import Host, Service

_IPV4_RX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SLUG_RX = re.compile(r"[^a-z0-9.-]+")


@register_step(
    name="shodan_lookup",
    description=(
        "Passive host intelligence via Shodan — looks a target IP or "
        "hostname up in Shodan's database (no packet is sent to the "
        "target) and writes a Host note plus one Service note per "
        "observed open port, with product/version banners. Surfaces "
        "Shodan-reported CVEs as a next_hint for cve_lookup. Opt-in via "
        "SHODAN_API_KEY; skips silently if unset. Args: target (IP or "
        "hostname, required)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=30,
)
def step_shodan_lookup(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="target required (an IP or hostname)")

    if not is_shodan_configured():
        return StepResult(
            passed=False,
            message=(
                "Shodan not configured — set SHODAN_API_KEY to enable "
                "passive host intel"
            ),
        )
    api_key = os.environ["SHODAN_API_KEY"]

    if _IPV4_RX.match(target):
        ip: str | None = target
    else:
        ip = shodan_resolve(target, api_key=api_key)
    if not ip:
        return StepResult(
            passed=False, message=f"Shodan: could not resolve '{target}' to an IP",
        )

    host = shodan_host_lookup(ip, api_key=api_key)
    if host is None:
        return StepResult(passed=False, message=f"Shodan: no records for {ip}")

    _write_host(ctx, target, host)
    for svc in host.services:
        _write_service(ctx, host, svc)

    message = (
        f"Shodan: {host.ip} — {len(host.services)} service(s), "
        f"{len(host.vulns)} known CVE(s). Host + Service notes written to "
        "the vault (passive — no packets sent to the target)."
    )
    next_hint: str | None = None
    if host.vulns:
        shown = ", ".join(host.vulns[:10])
        next_hint = (
            f"Shodan flags these CVEs on {host.ip}: {shown}. Run cve_lookup "
            "on each service's product/version to confirm exploitability, "
            "then probe the confirmed ones directly."
        )
    return StepResult(passed=True, message=message, next_hint=next_hint)


# --- Internals --------------------------------------------------------


def _slug(value: str) -> str:
    return _SLUG_RX.sub("-", value.lower()).strip("-") or "unknown"


def _write_host(ctx: StepContext, target: str, host: ShodanHost) -> None:
    hostname = target if not _IPV4_RX.match(target) else (
        host.hostnames[0] if host.hostnames else host.ip
    )
    tech_stack = sorted({
        f"{s.product} {s.version}".strip()
        for s in host.services
        if s.product
    })
    lines = [f"# Shodan host intel — {host.ip}", ""]
    if host.org:
        lines.append(f"**Org:** {host.org}")
    if host.os:
        lines.append(f"**OS:** {host.os}")
    if host.hostnames:
        lines.append(f"**Hostnames:** {', '.join(host.hostnames)}")
    if host.vulns:
        lines += ["", "## CVEs flagged by Shodan", ""]
        lines += [f"- {v}" for v in host.vulns]
    lines += ["", "_Passive intel from Shodan — no packets were sent to the target._"]
    ctx.vault.write_note(
        path=f"hosts/shodan-{_slug(host.ip)}.md",
        model=Host(hostname=hostname, ip=host.ip, alive=True, tech_stack=tech_stack),
        body="\n".join(lines) + "\n",
    )


def _write_service(ctx: StepContext, host: ShodanHost, svc: ShodanService) -> None:
    protocol: Literal["tcp", "udp"] = "udp" if svc.transport == "udp" else "tcp"
    detail = f"{svc.product} {svc.version}".strip() or "unknown"
    body = f"# {host.ip}:{svc.port}/{protocol} — {detail}\n\nObserved by Shodan.\n"
    if svc.banner:
        body += f"\n```\n{svc.banner[:500]}\n```\n"
    ctx.vault.write_note(
        path=f"services/shodan-{_slug(host.ip)}-{svc.port}.md",
        model=Service(
            host=host.ip,
            port=svc.port,
            protocol=protocol,
            service=svc.product or "unknown",
            banner=svc.banner or None,
        ),
        body=body,
    )
