"""Render a pentest report from vault contents.

The engine walks the vault, collects typed notes per kind, and renders the
Jinja2 template that ships as package data at `hellhound/templates/
report.md.j2` — resolved relative to this module so a wheel or a frozen
binary finds it too. Malformed notes are skipped (not raised) so a single
bad file doesn't abort an entire engagement report — rationale: the agent
loop is best-effort and may have written a half-finished note before
crashing.
"""
from pathlib import Path

import jinja2

from hellhound.config import Engagement, Scope
from hellhound.data.cwes import lookup as _lookup_cwe
from hellhound.vault import Credential, Finding, Frontmatter, Host, Service, Vault
from hellhound.vault.schema import parse_note

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
TEMPLATE_NAME = "report.md.j2"


# Number of top findings (by CVSS desc) to surface in the auto exec
# summary. 3 is enough to convey the main risks without bloating.
_AUTO_SUMMARY_TOP_FINDINGS = 3


def _build_auto_exec_summary(
    findings: list[Finding],
    hosts: list[Host],
    services: list[Service],
    credentials: list[Credential],
) -> str:
    """Generate a one-paragraph executive summary from vault contents.

    Replaces the placeholder '(see TUI completion screen)' the CLI used
    to pass through. The structure is intentionally consistent across
    engagements so a client can compare reports:
      "<N> findings (top: <title> CVSS <score>). <M> hosts, <K>
      services. <W> credentials recovered. Highest verdict: <verdict>."
    """
    actionable = [
        f for f in findings if f.status not in ("false_positive",)
    ]
    actionable.sort(key=lambda f: -f.cvss)

    if not actionable:
        return (
            f"{len(hosts)} host{'s' if len(hosts) != 1 else ''} enumerated, "
            f"{len(services)} service{'s' if len(services) != 1 else ''} "
            f"identified. No actionable findings."
        )

    top = actionable[:_AUTO_SUMMARY_TOP_FINDINGS]
    top_str = ", ".join(
        f"{f.title} (CVSS {f.cvss:.1f})" for f in top
    )

    confirmed = sum(1 for f in actionable if f.status == "confirmed")
    candidate = sum(1 for f in actionable if f.status == "candidate")

    verdict = _risk_verdict(actionable[0].cvss)

    return (
        f"{len(actionable)} finding{'s' if len(actionable) != 1 else ''} "
        f"({confirmed} confirmed, {candidate} candidate) across "
        f"{len(hosts)} host{'s' if len(hosts) != 1 else ''} and "
        f"{len(services)} service{'s' if len(services) != 1 else ''}. "
        f"Top: {top_str}. "
        f"{len(credentials)} credential{'s' if len(credentials) != 1 else ''} "
        f"recovered. Risk verdict: {verdict}."
    )


def _risk_verdict(top_cvss: float) -> str:
    """Map the highest CVSS score to a one-word risk classification."""
    if top_cvss >= 9.0:
        return "CRITICAL"
    if top_cvss >= 7.0:
        return "HIGH"
    if top_cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


def _enrich_finding_with_remediation(finding: Finding) -> dict[str, object]:
    """Wrap a Finding with the resolved remediation text from the CWE
    library. The Jinja template reads `remediation_text` directly from
    the wrapped dict, freeing the caller from the lookup."""
    remediation_text: str | None = None
    cwe_title: str | None = None
    if finding.cwe is not None:
        entry = _lookup_cwe(finding.cwe)
        if entry is not None:
            remediation_text = entry.remediation
            cwe_title = entry.title
    return {
        "finding": finding,
        "remediation_text": remediation_text,
        "cwe_title": cwe_title,
    }


class ReportEngine:
    """Render a pentest report from a populated vault."""

    def __init__(self) -> None:
        self._env = jinja2.Environment(
            loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,  # plain markdown output, not HTML
            trim_blocks=True,
            lstrip_blocks=True,
            undefined=jinja2.StrictUndefined,  # surface missing template vars loudly
        )

    def _collect[T: Frontmatter](
        self, vault: Vault, kind: str, model: type[T]
    ) -> list[T]:
        """Walk vault/<kind>/ and parse every note. Skip unparseable."""
        items: list[T] = []
        for rel in vault.list_notes(kind):
            try:
                meta, _ = parse_note(vault._resolve(rel).read_text(), model)
                items.append(meta)
            except (ValueError, OSError):
                continue
        return items

    def render(
        self,
        *,
        vault: Vault,
        engagement: Engagement,
        scope: Scope,
        stealth_profile: str,
        audit_hash: str,
        exec_summary: str | None = None,
        remediations: dict[str, str] | None = None,
    ) -> str:
        """Render the report template.

        ``exec_summary=None`` (the default) auto-builds a one-paragraph
        summary from vault contents (top findings + counts + risk
        verdict). Pass an explicit string to override — used historically
        when the CLI passed through agent-supplied text.
        """
        hosts = self._collect(vault, "hosts", Host)
        services = self._collect(vault, "services", Service)
        findings = self._collect(vault, "findings", Finding)
        credentials = self._collect(vault, "creds", Credential)

        if exec_summary is None:
            exec_summary = _build_auto_exec_summary(
                findings, hosts, services, credentials
            )

        # Wrap each finding with its resolved remediation so the template
        # doesn't have to look up the CWE library itself.
        enriched_findings = [
            _enrich_finding_with_remediation(f) for f in findings
        ]

        template = self._env.get_template(TEMPLATE_NAME)
        return template.render(
            engagement=engagement,
            scope=scope,
            stealth_profile=stealth_profile,
            exec_summary=exec_summary,
            audit_hash=audit_hash,
            hosts=hosts,
            services=services,
            findings=findings,  # raw list for at-a-glance counters
            enriched_findings=enriched_findings,  # for the per-finding loop
            credentials=credentials,
            remediations=remediations or {},
        )
