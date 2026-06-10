"""osint_leak_hunt — query public breach databases for credentials
associated with the target domain, and materialize what we find as
``Credential`` notes (and a ``Note`` inventory of seen breaches).

Both providers are opt-in via env vars. If neither is configured, the
step returns passed=False with a clear "no provider configured" message
— no cost, no surprise, no agent crash. Cost when configured:

- HIBP : $3.95/mo flat (queries are free under that)
- DeHashed : ~$5.49/mo basic

In practice the LLM cost of an engagement dwarfs both. The kill chain
(one cred found + sprayed on the login page) is worth orders of
magnitude more than the subscriptions.
"""
from __future__ import annotations

import os
import re

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.exploit.osint_leaks import (
    LeakRecord,
    is_dehashed_configured,
    is_hibp_configured,
    query_dehashed,
    query_hibp_domain_breaches,
)
from hellhound.vault.schema import Credential, Frontmatter


@register_step(
    name="osint_leak_hunt",
    description=(
        "Query public breach databases (HIBP for domain breach history, "
        "DeHashed for full leaked records) for the target domain, and "
        "materialize each leaked credential as a Credential note "
        "(source=leaked) the agent can spray on discovered login forms. "
        "Both providers are opt-in via env vars (HIBP_API_KEY, "
        "DEHASHED_API_KEY + DEHASHED_EMAIL). The step skips silently when "
        "neither is configured. Args: target_domain (required)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target_domain": {"type": "string"}},
        "required": ["target_domain"],
    },
    default_timeout_s=60,
)
def step_osint_leak_hunt(ctx: StepContext) -> StepResult:
    domain = str(ctx.args.get("target_domain", "")).strip()
    if not domain:
        return StepResult(passed=False, message="target_domain required")

    hibp_on = is_hibp_configured()
    dh_on = is_dehashed_configured()
    if not hibp_on and not dh_on:
        return StepResult(
            passed=False,
            message=(
                "OSINT providers not configured — set HIBP_API_KEY and/or "
                "DEHASHED_API_KEY + DEHASHED_EMAIL to enable leak hunting"
            ),
        )

    # 1. HIBP: which emails under this domain have ever been breached?
    breaches: dict[str, list[str]] = {}
    if hibp_on:
        breaches = query_hibp_domain_breaches(
            domain, api_key=os.environ["HIBP_API_KEY"],
        )
        if breaches:
            _write_breach_inventory(ctx, domain, breaches)

    # 2. DeHashed: full leaked records (email, password / hash).
    records: list[LeakRecord] = []
    if dh_on:
        records = query_dehashed(
            domain,
            api_key=os.environ["DEHASHED_API_KEY"],
            email=os.environ["DEHASHED_EMAIL"],
        )
        for record in records:
            _write_credential(ctx, record, domain)

    if records:
        return StepResult(
            passed=True,
            message=(
                f"OSINT: {len(records)} leaked credential(s) for {domain} "
                f"written to vault/creds/ (source=leaked) — feed them to "
                "hydra_brute / login on every discovered login form"
            ),
            next_hint=(
                "Spray these creds on every login form you find. Old leaks "
                "are still good: users reuse passwords across services."
            ),
        )

    if breaches:
        return StepResult(
            passed=True,
            message=(
                f"OSINT: {len(breaches)} email(s) under {domain} appear in "
                f"public breaches (see notes/osint-breaches-*.md). No full "
                "creds without DeHashed; consider configuring it."
            ),
        )

    return StepResult(
        passed=False,
        message=f"OSINT: no leaks found for {domain}",
    )


# --- Internals --------------------------------------------------------


_SLUG_RX = re.compile(r"[^a-z0-9]+")


def _slug(value: str) -> str:
    return _SLUG_RX.sub("-", value.lower()).strip("-") or "unknown"


def _write_breach_inventory(
    ctx: StepContext, domain: str, breaches: dict[str, list[str]],
) -> None:
    """One Note listing every (email, breaches[]) seen by HIBP. Acts as
    the candidate list for cred-spraying even when DeHashed isn't set up."""
    lines = [
        f"# OSINT breach inventory — {domain}",
        "",
        f"HIBP reports {len(breaches)} email(s) under `{domain}` in known "
        "breaches. These are spray candidates: try previously-leaked "
        "passwords on every login form found during this engagement.",
        "",
        "| Email | Breaches |",
        "|---|---|",
    ]
    for email, brs in sorted(breaches.items()):
        lines.append(f"| `{email}` | {', '.join(brs)} |")
    ctx.vault.write_note(
        path=f"notes/osint-breaches-{_slug(domain)}.md",
        model=Frontmatter(),
        body="\n".join(lines) + "\n",
    )


def _write_credential(
    ctx: StepContext, record: LeakRecord, domain: str,
) -> None:
    """Materialize one LeakRecord as a Credential note with source=leaked.

    The discovered creds feed the existing cred-spray tooling
    (hydra_brute, login) directly — Credential is the canonical input
    for those.
    """
    cred = Credential(
        host=domain,
        service="generic",  # we don't know the service yet — caller decides
        port=None,
        username=record.username or record.email,
        password=record.password or None,
        hash=record.password_hash or None,
        source="leaked",
        verified=False,
    )
    slug = _slug(f"{record.email}-{record.source}")
    ctx.vault.write_note(
        path=f"creds/leaked-{slug}.md",
        model=cred,
        body=(
            f"# Leaked credential — {record.email}\n\n"
            f"**Source:** {record.source} (via DeHashed)\n\n"
            f"**Email:** {record.email}\n\n"
            "Try this on every discovered login form. Old leaks are still "
            "good — password reuse is rampant.\n"
        ),
    )
