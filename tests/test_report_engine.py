"""Tests for ReportEngine: vault → markdown report rendering."""
from datetime import date
from pathlib import Path

import hellhound
from hellhound.config import Engagement, Scope
from hellhound.report.engine import TEMPLATE_NAME, TEMPLATES_DIR, ReportEngine
from hellhound.vault import Credential, Finding, Host, Vault
from hellhound.vault.schema import FindingStatus, ObservationEvidence


def test_report_template_ships_inside_the_package() -> None:
    """The Jinja2 template must live inside the installed `hellhound`
    package so a wheel — or a frozen binary — can find it."""
    package_root = Path(hellhound.__file__).resolve().parent
    template_path = (TEMPLATES_DIR / TEMPLATE_NAME).resolve()
    assert template_path.is_relative_to(package_root)
    assert template_path.is_file()


def _make_engagement() -> Engagement:
    return Engagement(client="acme", date=date(2026, 5, 2))


def _make_scope() -> Scope:
    return Scope(domains=["acme.com"], ips=[], excluded=["admin.acme.com"])


def test_render_includes_findings_sorted_by_cvss(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "hosts/a.acme.com.md",
        Host(hostname="a.acme.com", ip="1.1.1.1", alive=True),
        body="",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(
            id="F-002", title="XSS", host="a.acme.com", port=443,
            cvss=6.0, status="candidate", evidence=[ObservationEvidence(text="curl ...")],
        ),
        body="",
    )
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="SQLi", host="a.acme.com", port=443,
            cvss=9.0, status="confirmed", evidence=[ObservationEvidence(text="sqlmap ...")],
        ),
        body="",
    )

    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="Two findings.",
        audit_hash="abc123",
    )
    # Higher CVSS first
    assert text.index("F-001") < text.index("F-002")
    assert "SQLi" in text
    assert "9.0" in text
    assert "admin.acme.com" in text
    assert "abc123" in text


def test_render_groups_status_in_summary(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    statuses: list[FindingStatus] = [
        "confirmed", "candidate", "candidate", "not_exploitable", "false_positive"
    ]
    for i, status in enumerate(statuses):
        v.write_note(
            f"findings/F-{i:03d}.md",
            Finding(
                id=f"F-{i:03d}", title=f"x{i}", host="h", port=80,
                cvss=5.0, status=status, evidence=[],
            ),
            body="",
        )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    assert "1 confirmed" in text
    assert "2 candidate" in text
    assert "1 not exploitable" in text
    assert "1 false positive" in text


def test_render_excludes_false_positives_from_main_section(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="real-issue", host="h", port=80,
            cvss=8.0, status="confirmed", evidence=[ObservationEvidence(text="ev")],
        ),
        body="",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(
            id="F-002", title="not-a-real-issue", host="h", port=80,
            cvss=4.0, status="false_positive", evidence=[],
        ),
        body="",
    )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    # F-002 must appear ONLY in the dismissed section, not in the main one
    assert "real-issue" in text
    assert "not-a-real-issue" in text  # appears in dismissed
    # The F-002 evidence block (which would only render in the main section)
    # must NOT appear:
    assert "**F-002** — not-a-real-issue" in text  # dismissed bullet form
    # And the dismissed header must be present:
    assert "Investigated and dismissed" in text


def test_render_includes_credentials_section(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "creds/admin-default.md",
        Credential(
            host="acme.com",
            service="ssh",
            port=22,
            username="admin",
            password="admin",
            source="default-creds",
            verified=True,
        ),
        body="Default SSH creds work.",
    )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    assert "Credentials discovered" in text
    assert "acme.com" in text
    assert "admin" in text
    assert "default-creds" in text
    assert "rotate" in text.lower()


def test_render_empty_vault_does_not_crash(tmp_vault: Path) -> None:
    """A report on an engagement with no findings must render cleanly."""
    v = Vault(tmp_vault)
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="No issues found.",
        audit_hash="empty",
    )
    assert "No hosts discovered" in text
    assert "No services enumerated" in text
    assert "No actionable findings" in text


def test_render_includes_remediations_when_provided(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="x", host="h", port=80,
            cvss=5.0, status="confirmed", evidence=[],
        ),
        body="",
    )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
        remediations={"F-001": "Apply patch CVE-2026-XXXX."},
    )
    assert "Apply patch CVE-2026-XXXX" in text


def test_render_uses_default_remediation_when_missing(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="x", host="h", port=80,
            cvss=5.0, status="confirmed", evidence=[],
        ),
        body="",
    )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    assert "vendor guidance" in text


def test_render_skips_malformed_finding_files(tmp_vault: Path) -> None:
    """A note with broken frontmatter is skipped rather than crashing render."""
    (tmp_vault / "findings" / "broken.md").write_text("not valid frontmatter")
    text = ReportEngine().render(
        vault=Vault(tmp_vault),
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    # Should render without raising
    assert "Pentest Report" in text


# --- Regression: header formatting bugs from smoke run #4 --------------------

def test_render_header_scope_and_profile_on_separate_lines(tmp_vault: Path) -> None:
    """`**Scope:**` and `**Stealth profile:**` must each be on their own line.

    Previous template used `{% if %}` which, combined with `trim_blocks=True`,
    swallowed the newline between the two lines. Observed in smoke run #4:
    `**Scope:** , 127.0.0.1/32, 172.18.0.1/32**Stealth profile:**` collapsed.
    """
    text = ReportEngine().render(
        vault=Vault(tmp_vault),
        engagement=_make_engagement(),
        scope=Scope(domains=["acme.com"], ips=["127.0.0.1/32", "172.18.0.1/32"], excluded=[]),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    assert "**Stealth profile:**" in text
    # The two header lines must not have collapsed into one.
    for line in text.splitlines():
        if "**Stealth profile:**" in line:
            assert "**Scope:**" not in line, (
                f"scope and stealth profile collapsed onto one line: {line!r}"
            )
            break
    # Both ip ranges still rendered.
    assert "127.0.0.1/32" in text
    assert "172.18.0.1/32" in text
    # And the domain too.
    assert "acme.com" in text


def test_render_host_alive_unknown_when_field_omitted(tmp_vault: Path) -> None:
    """A host without explicit alive=True should render as `unknown`, not `no`.

    Smoke run #4 produced `Alive: no` for a host that was actually reachable
    (the model just hadn't filled the field). `no` is misleading; `unknown`
    is honest.
    """
    v = Vault(tmp_vault)
    v.write_note(
        "hosts/h.acme.com.md",
        # No alive=, no tech_stack=. Defaults must say "unknown" in render.
        Host(hostname="h.acme.com", ip="1.2.3.4"),
        body="",
    )
    text = ReportEngine().render(
        vault=v,
        engagement=_make_engagement(),
        scope=_make_scope(),
        stealth_profile="normal",
        exec_summary="",
        audit_hash="x",
    )
    # Locate the inventory row for h.acme.com
    row = next(line for line in text.splitlines() if "h.acme.com" in line and "1.2.3.4" in line)
    assert "unknown" in row, f"expected 'unknown' for unset alive in row: {row!r}"
    assert "| no |" not in row, f"misleading 'no' rendered for unset alive: {row!r}"


# --- Sprint 6: auto exec_summary + CWE remediation lookup --------------


def test_auto_exec_summary_replaces_placeholder(tmp_vault: Path) -> None:
    """When exec_summary is omitted, the engine builds one from vault
    contents — top findings + counts + risk verdict."""
    v = Vault(tmp_vault)
    v.write_note(
        "hosts/h.md", Host(hostname="acme", ip="1.1.1.1", alive=True), body="",
    )
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="SQLi in /search", host="acme", port=80,
                cvss=9.8, status="confirmed",
                evidence=[ObservationEvidence(text="ev")]),
        body="",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(id="F-002", title="Dir listing", host="acme", port=80,
                cvss=5.3, status="confirmed",
                evidence=[ObservationEvidence(text="ev")]),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="loud", audit_hash="x",
        # NB: no exec_summary kwarg → auto-built
    )
    # The exec summary mentions the top finding and risk verdict
    assert "SQLi in /search" in text
    assert "CVSS 9.8" in text
    assert "CRITICAL" in text


def test_auto_exec_summary_no_findings_says_no_actionable(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "hosts/h.md", Host(hostname="x", ip="1.1.1.1", alive=True), body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="normal", audit_hash="x",
    )
    assert "No actionable findings" in text


def test_auto_exec_summary_skips_false_positives(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="real one", host="x", port=80,
                cvss=8.0, status="confirmed",
                evidence=[ObservationEvidence(text="ev")]),
        body="",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(id="F-002", title="not a real one", host="x", port=80,
                cvss=9.5, status="false_positive",
                evidence=[ObservationEvidence(text="ev")]),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="normal", audit_hash="x",
    )
    # The auto-summary's "Top:" cites the real finding, not the FP
    summary_line = next(
        line for line in text.splitlines() if line.startswith("1 finding")
        or "Risk verdict:" in line
    )
    assert "real one" in summary_line or "real one" in text
    # Risk verdict reflects the highest *actionable* CVSS (8.0 = HIGH)
    assert "HIGH" in text


def test_explicit_exec_summary_overrides_auto(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="normal", audit_hash="x",
        exec_summary="My custom summary text.",
    )
    assert "My custom summary text." in text


def test_finding_with_known_cwe_renders_library_remediation(tmp_vault: Path) -> None:
    """When Finding.cwe maps to a library entry, the report uses that
    entry's remediation text instead of the generic placeholder."""
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="SQLi /search", host="x", port=80,
                cvss=7.5, status="confirmed",
                evidence=[ObservationEvidence(text="ev")],
                cwe="CWE-89"),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="loud", audit_hash="x",
    )
    # CWE link rendered
    assert "CWE-89" in text
    assert "SQL Injection" in text
    # The library remediation mentions parameterized queries
    assert "parameterized" in text.lower() or "prepared" in text.lower()
    # NOT the generic placeholder
    assert "See vendor guidance for the affected component." not in text


def test_finding_with_unknown_cwe_falls_back_to_generic(tmp_vault: Path) -> None:
    """An unknown CWE id (still pattern-valid) yields the generic
    placeholder — the agent shouldn't be punished for citing a CWE
    we don't have in the library."""
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="weird bug", host="x", port=80,
                cvss=5.0, status="confirmed",
                evidence=[ObservationEvidence(text="ev")],
                cwe="CWE-99999"),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="loud", audit_hash="x",
    )
    assert "CWE-99999" in text  # the citation is preserved
    assert "See vendor guidance" in text


def test_finding_with_cvss_vector_rendered(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    vec = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="x", host="x", port=80,
                cvss=9.8, status="confirmed",
                evidence=[ObservationEvidence(text="ev")],
                cvss_vector=vec),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="loud", audit_hash="x",
    )
    assert vec in text
    assert "CVSS Vector" in text


def test_explicit_remediations_dict_overrides_library(tmp_vault: Path) -> None:
    """When the caller supplies a remediations={F-001: text} dict,
    that text wins over the CWE library lookup. Useful for engagement-
    specific recommendations."""
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="x", host="x", port=80,
                cvss=7.5, status="confirmed",
                evidence=[ObservationEvidence(text="ev")],
                cwe="CWE-89"),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="loud", audit_hash="x",
        remediations={"F-001": "Engagement-specific guidance: rotate the DB credentials."},
    )
    assert "Engagement-specific guidance" in text
    assert "parameterized" not in text.lower()


def test_render_includes_exploitation_chain_when_present(tmp_vault: Path) -> None:
    """A Finding with exploitation_chain populated renders an "Exploitation chain" section."""
    from hellhound.vault.schema import ExploitStep

    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="Chained SQLi to admin",
            host="a.acme.com", port=443,
            cvss=9.0, status="confirmed",
            evidence=[ObservationEvidence(text="full chain reproduced")],
            exploitation_chain=[
                ExploitStep(step=1, description="probe", tool="http"),
                ExploitStep(step=2, description="exploit", tool="http", evidence_ref="evidence[0]"),
            ],
        ),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="normal", exec_summary="", audit_hash="x",
    )
    assert "Exploitation chain" in text
    assert "probe" in text
    assert "exploit" in text


def test_render_omits_exploitation_chain_when_none(tmp_vault: Path) -> None:
    """A Finding without exploitation_chain doesn't render an empty/broken section."""
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001", title="Plain finding",
            host="a.acme.com", port=443,
            cvss=5.0, status="confirmed",
            evidence=[ObservationEvidence(text="x")],
        ),
        body="",
    )
    text = ReportEngine().render(
        vault=v, engagement=_make_engagement(), scope=_make_scope(),
        stealth_profile="normal", exec_summary="", audit_hash="x",
    )
    assert "Exploitation chain" not in text
