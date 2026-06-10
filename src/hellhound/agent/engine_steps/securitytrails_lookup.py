"""securitytrails_lookup — passive subdomain enumeration (recon, zero-touch).

Pulls SecurityTrails' historical/passive DNS for a domain and materializes
the discovered subdomains: one Host note per subdomain (capped) plus a
single inventory Note listing them all. The hosts are marked alive=None
(unknown) — SecurityTrails is passive, nothing was probed — so the agent
knows to confirm reachability with recon_sweep / http next.

Opt-in via SECURITYTRAILS_API_KEY; skips silently when unset.
"""
import os

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.recon.securitytrails import (
    is_securitytrails_configured,
    normalize_domain,
    securitytrails_subdomains,
)
from hellhound.vault.schema import Frontmatter, Host

MAX_HOST_NOTES = 50  # cap materialized Host notes; the inventory keeps the full list


@register_step(
    name="securitytrails_lookup",
    description=(
        "Passive subdomain enumeration via SecurityTrails — returns the "
        "subdomains SecurityTrails has historically seen for a domain "
        "(no packet is sent to the target). Writes one Host note per "
        "subdomain (capped) marked alive=unknown, plus an inventory Note "
        "with the full list. Opt-in via SECURITYTRAILS_API_KEY; skips "
        "silently if unset. Args: target (a domain, required)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=30,
)
def step_securitytrails_lookup(ctx: StepContext) -> StepResult:
    domain = normalize_domain(str(ctx.args.get("target", "")))
    if not domain:
        return StepResult(passed=False, message="target required (a domain)")

    if not is_securitytrails_configured():
        return StepResult(
            passed=False,
            message=(
                "SecurityTrails not configured — set SECURITYTRAILS_API_KEY "
                "to enable passive subdomain enumeration"
            ),
        )

    subs = securitytrails_subdomains(
        domain, api_key=os.environ["SECURITYTRAILS_API_KEY"],
    )
    if not subs:
        return StepResult(
            passed=False, message=f"SecurityTrails: no subdomains for {domain}",
        )

    _write_inventory(ctx, domain, subs)
    for fqdn in subs[:MAX_HOST_NOTES]:
        _write_host(ctx, fqdn)

    shown = min(len(subs), MAX_HOST_NOTES)
    return StepResult(
        passed=True,
        message=(
            f"SecurityTrails: {len(subs)} subdomain(s) for {domain} "
            f"({shown} as Host notes, full list in notes/). Passive — none "
            "were probed."
        ),
        next_hint=(
            "These subdomains are unconfirmed. Probe them (recon_sweep / "
            "http / shodan_lookup) to find which are alive and what services "
            "they run — expanded surface often hides the soft target."
        ),
    )


# --- Internals --------------------------------------------------------


def _slug(value: str) -> str:
    return value.lower().replace("/", "-")


def _write_inventory(ctx: StepContext, domain: str, subs: list[str]) -> None:
    lines = [
        f"# SecurityTrails subdomains — {domain}",
        "",
        f"SecurityTrails has seen **{len(subs)}** subdomain(s) under "
        f"`{domain}` (passive/historical DNS — not probed by us).",
        "",
    ]
    lines += [f"- {s}" for s in subs]
    ctx.vault.write_note(
        path=f"notes/securitytrails-{_slug(domain)}.md",
        model=Frontmatter(),
        body="\n".join(lines) + "\n",
    )


def _write_host(ctx: StepContext, fqdn: str) -> None:
    ctx.vault.write_note(
        path=f"hosts/securitytrails-{_slug(fqdn)}.md",
        model=Host(hostname=fqdn, ip=None, alive=None, tech_stack=[]),
        body=(
            f"# {fqdn}\n\nDiscovered via SecurityTrails passive DNS. "
            "Reachability not yet confirmed — probe to verify.\n"
        ),
    )
