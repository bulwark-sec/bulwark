"""virustotal_lookup — passive subdomain + DNS-resolution intel (zero-touch).

Pulls VirusTotal's aggregated passive DNS for a domain: the subdomains it
has seen and the apex domain's resolved A/AAAA IPs. Materializes one Host
note per subdomain (capped, alive=unknown) plus an inventory Note that
also lists the resolved IPs, and hints the agent to feed those IPs to
shodan_lookup / censys_lookup. Complements securitytrails_lookup (different
feeds, different coverage).

Opt-in via VIRUSTOTAL_API_KEY; skips silently when unset.
"""
import os

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.recon.securitytrails import normalize_domain
from hellhound.recon.virustotal import (
    is_virustotal_configured,
    virustotal_resolved_ips,
    virustotal_subdomains,
)
from hellhound.vault.schema import Frontmatter, Host

MAX_HOST_NOTES = 50


@register_step(
    name="virustotal_lookup",
    description=(
        "Passive subdomain + DNS-resolution intel via VirusTotal — returns "
        "the subdomains VT has seen for a domain plus the apex domain's "
        "resolved IPs (no packet is sent to the target). Writes one Host "
        "note per subdomain (capped, alive=unknown) plus an inventory Note "
        "listing subdomains and resolved IPs; hints to feed the IPs to "
        "shodan_lookup / censys_lookup. Opt-in via VIRUSTOTAL_API_KEY; "
        "skips silently if unset. Args: target (a domain, required)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=40,
)
def step_virustotal_lookup(ctx: StepContext) -> StepResult:
    domain = normalize_domain(str(ctx.args.get("target", "")))
    if not domain:
        return StepResult(passed=False, message="target required (a domain)")

    if not is_virustotal_configured():
        return StepResult(
            passed=False,
            message=(
                "VirusTotal not configured — set VIRUSTOTAL_API_KEY to enable "
                "passive subdomain / resolution intel"
            ),
        )
    api_key = os.environ["VIRUSTOTAL_API_KEY"]

    subs = virustotal_subdomains(domain, api_key=api_key)
    ips = virustotal_resolved_ips(domain, api_key=api_key)
    if not subs and not ips:
        return StepResult(passed=False, message=f"VirusTotal: no intel for {domain}")

    _write_inventory(ctx, domain, subs, ips)
    for fqdn in subs[:MAX_HOST_NOTES]:
        _write_host(ctx, fqdn)

    shown = min(len(subs), MAX_HOST_NOTES)
    message = (
        f"VirusTotal: {len(subs)} subdomain(s) ({shown} as Host notes) and "
        f"{len(ips)} resolved IP(s) for {domain}. Passive — none probed."
    )
    hints: list[str] = []
    if ips:
        hints.append(
            f"Resolved IPs: {', '.join(ips[:10])}. Feed each to shodan_lookup "
            "/ censys_lookup for ports + software, then probe directly."
        )
    if subs:
        hints.append("Probe the subdomains (recon_sweep / http) to confirm which are alive.")
    return StepResult(
        passed=True, message=message, next_hint=" ".join(hints) or None,
    )


# --- Internals --------------------------------------------------------


def _slug(value: str) -> str:
    return value.lower().replace("/", "-")


def _write_inventory(
    ctx: StepContext, domain: str, subs: list[str], ips: list[str],
) -> None:
    lines = [f"# VirusTotal intel — {domain}", ""]
    if ips:
        lines += [f"**Resolved IPs:** {', '.join(ips)}", ""]
    lines += [
        f"VirusTotal has seen **{len(subs)}** subdomain(s) under `{domain}` "
        "(passive DNS — not probed by us).",
        "",
    ]
    lines += [f"- {s}" for s in subs]
    ctx.vault.write_note(
        path=f"notes/virustotal-{_slug(domain)}.md",
        model=Frontmatter(),
        body="\n".join(lines) + "\n",
    )


def _write_host(ctx: StepContext, fqdn: str) -> None:
    ctx.vault.write_note(
        path=f"hosts/virustotal-{_slug(fqdn)}.md",
        model=Host(hostname=fqdn, ip=None, alive=None, tech_stack=[]),
        body=(
            f"# {fqdn}\n\nDiscovered via VirusTotal passive DNS. "
            "Reachability not yet confirmed — probe to verify.\n"
        ),
    )
