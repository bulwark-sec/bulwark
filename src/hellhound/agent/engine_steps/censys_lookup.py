"""censys_lookup — passive host intelligence from Censys (recon, zero-touch).

Looks a target IP up in Censys instead of probing it: Censys' own
scanners already mapped the open ports, service names, and software
product/version. Materializes a Host note + one Service note per
observed port, and surfaces the discovered software as a cve_lookup
next_hint (Censys doesn't ship CVEs directly, but versions feed the
catalog).

Censys' host view is keyed by IP — pass an IP (resolve a hostname first
with shodan_lookup / recon_sweep). Opt-in via CENSYS_API_ID +
CENSYS_API_SECRET; skips silently when unset.
"""
import os
import re
from typing import Literal

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.recon.censys import (
    CensysHost,
    CensysService,
    censys_host_lookup,
    is_censys_configured,
)
from hellhound.vault.schema import Host, Service

_IPV4_RX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_SLUG_RX = re.compile(r"[^a-z0-9.-]+")


@register_step(
    name="censys_lookup",
    description=(
        "Passive host intelligence via Censys — looks a target IP up in "
        "Censys' database (no packet is sent to the target) and writes a "
        "Host note plus one Service note per observed open port, with "
        "service names and software product/version. Surfaces discovered "
        "software as a cve_lookup next_hint. Censys' host view is keyed by "
        "IP: pass an IP (resolve a hostname first). Opt-in via "
        "CENSYS_API_ID + CENSYS_API_SECRET; skips silently if unset. "
        "Args: target (IP, required)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=30,
)
def step_censys_lookup(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="target required (an IP)")

    if not is_censys_configured():
        return StepResult(
            passed=False,
            message=(
                "Censys not configured — set CENSYS_API_ID + "
                "CENSYS_API_SECRET to enable passive host intel"
            ),
        )

    if not _IPV4_RX.match(target):
        return StepResult(
            passed=False,
            message=(
                f"Censys host view needs an IP, got '{target}' — resolve the "
                "hostname first (shodan_lookup or recon_sweep), then pass the IP"
            ),
        )

    host = censys_host_lookup(
        target,
        api_id=os.environ["CENSYS_API_ID"],
        api_secret=os.environ["CENSYS_API_SECRET"],
    )
    if host is None:
        return StepResult(passed=False, message=f"Censys: no records for {target}")

    _write_host(ctx, host)
    for svc in host.services:
        _write_service(ctx, host, svc)

    software = sorted({
        f"{s.product} {s.version}".strip() for s in host.services if s.product
    })
    message = (
        f"Censys: {host.ip} — {len(host.services)} service(s). Host + "
        "Service notes written (passive — no packets sent to the target)."
    )
    next_hint: str | None = None
    if software:
        next_hint = (
            f"Censys sees this software on {host.ip}: {', '.join(software)}. "
            "Run cve_lookup on each product/version to find known CVEs."
        )
    return StepResult(passed=True, message=message, next_hint=next_hint)


# --- Internals --------------------------------------------------------


def _slug(value: str) -> str:
    return _SLUG_RX.sub("-", value.lower()).strip("-") or "unknown"


def _write_host(ctx: StepContext, host: CensysHost) -> None:
    hostname = host.names[0] if host.names else host.ip
    tech_stack = sorted({
        f"{s.product} {s.version}".strip() for s in host.services if s.product
    })
    lines = [f"# Censys host intel — {host.ip}", ""]
    if host.asn_org:
        lines.append(f"**AS:** {host.asn_org}")
    if host.names:
        lines.append(f"**Names:** {', '.join(host.names)}")
    lines += ["", "_Passive intel from Censys — no packets were sent to the target._"]
    ctx.vault.write_note(
        path=f"hosts/censys-{_slug(host.ip)}.md",
        model=Host(hostname=hostname, ip=host.ip, alive=True, tech_stack=tech_stack),
        body="\n".join(lines) + "\n",
    )


def _write_service(ctx: StepContext, host: CensysHost, svc: CensysService) -> None:
    protocol: Literal["tcp", "udp"] = "udp" if svc.transport == "udp" else "tcp"
    detail = f"{svc.product} {svc.version}".strip() or svc.service_name or "unknown"
    body = f"# {host.ip}:{svc.port}/{protocol} — {detail}\n\nObserved by Censys.\n"
    if svc.banner:
        body += f"\n```\n{svc.banner[:500]}\n```\n"
    ctx.vault.write_note(
        path=f"services/censys-{_slug(host.ip)}-{svc.port}.md",
        model=Service(
            host=host.ip,
            port=svc.port,
            protocol=protocol,
            service=svc.product or svc.service_name or "unknown",
            banner=svc.banner or None,
        ),
        body=body,
    )
