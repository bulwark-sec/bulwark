"""Tests for vault note BODY structure linting (vault/body.py).

The frontmatter is validated by the pydantic schema + completeness_errors().
This module governs the markdown BODY: every note kind has a contract of
sections it should contain so the .md reads like a real report entry. The
lint is SOFT — it returns advisory warnings, it never raises or blocks a
write.
"""
from hellhound.vault.body import SECTION_SPECS, body_lint, body_template

# A fully-structured finding body (canonical section names).
_FULL_FINDING = """\
## Summary
SQL injection in /rest/products/search returns the full product table.

## Reproduction
1. GET /rest/products/search?q=test' OR '1'='1
2. Observe 37 rows returned instead of 1.

## Impact
Full read of the products table; pivot to the wider DB via UNION.

## Remediation
Use parameterised queries / an ORM; never concatenate user input into SQL.

## References
- CWE-89
- https://owasp.org/www-community/attacks/SQL_Injection
"""


def test_full_finding_body_has_no_warnings() -> None:
    assert body_lint("finding", _FULL_FINDING) == []


def test_finding_missing_remediation_warns() -> None:
    body = "## Summary\nx\n\n## Reproduction\ny\n\n## Impact\nz\n"
    warnings = body_lint("finding", body)
    assert any("remediation" in w.lower() for w in warnings)


def test_finding_missing_multiple_sections_warns_each() -> None:
    warnings = body_lint("finding", "## Summary\njust a summary\n")
    joined = " ".join(warnings).lower()
    assert "reproduction" in joined
    assert "impact" in joined
    assert "remediation" in joined


def test_finding_empty_section_warns() -> None:
    """A heading with no content under it is as bad as a missing section."""
    body = "## Summary\n\n## Reproduction\nsteps\n\n## Impact\ni\n\n## Remediation\nfix\n"
    warnings = body_lint("finding", body)
    assert any("summary" in w.lower() for w in warnings)


def test_finding_references_is_optional() -> None:
    """References missing must NOT warn — it is an optional section."""
    body = "## Summary\ns\n\n## Reproduction\nr\n\n## Impact\ni\n\n## Remediation\nm\n"
    warnings = body_lint("finding", body)
    assert all("reference" not in w.lower() for w in warnings)


def test_reproduction_alias_steps_to_reproduce() -> None:
    body = (
        "## Summary\ns\n\n## Steps to Reproduce\n1. do x\n\n"
        "## Impact\ni\n\n## Remediation\nm\n"
    )
    assert body_lint("finding", body) == []


def test_remediation_alias_fix() -> None:
    body = "## Summary\ns\n\n## Reproduction\nr\n\n## Impact\ni\n\n## Fix\npatch it\n"
    assert body_lint("finding", body) == []


def test_heading_case_and_trailing_colon_tolerated() -> None:
    body = "## summary:\ns\n\n## reproduction\nr\n\n## impact\ni\n\n## remediation\nm\n"
    assert body_lint("finding", body) == []


def test_heading_level_tolerated() -> None:
    """Any heading level (#, ##, ###) counts as a section marker."""
    body = "# Summary\ns\n\n### Reproduction\nr\n\n#### Impact\ni\n\n## Remediation\nm\n"
    assert body_lint("finding", body) == []


def test_raw_kind_never_warns() -> None:
    """raw notes are the free-form scratch pad — no structure imposed."""
    assert body_lint("raw", "") == []
    assert body_lint("raw", "anything at all") == []


def test_unknown_kind_never_warns() -> None:
    assert body_lint("totally-unknown", "") == []


def test_host_requires_summary() -> None:
    assert any("summary" in w.lower() for w in body_lint("host", "no headings here"))
    assert body_lint("host", "## Summary\nWeb host, Node/Express stack.\n") == []


def test_service_requires_summary() -> None:
    assert any("summary" in w.lower() for w in body_lint("service", ""))
    assert body_lint("service", "## Summary\nnginx 1.24 reverse proxy.\n") == []


def test_credential_requires_summary() -> None:
    assert any("summary" in w.lower() for w in body_lint("credential", ""))
    assert body_lint("credential", "## Summary\nFound in leaked /.env; unlocks DB.\n") == []


def test_empty_finding_body_warns_summary_first() -> None:
    warnings = body_lint("finding", "")
    assert warnings
    assert "summary" in warnings[0].lower()


def test_section_specs_cover_the_tool_kinds() -> None:
    """The kinds the write_note tool accepts (minus raw) must all have a spec."""
    for kind in ("finding", "host", "service", "credential"):
        assert kind in SECTION_SPECS
        assert SECTION_SPECS[kind]  # non-empty


def test_body_template_finding_lints_clean_when_filled() -> None:
    """The template skeleton names every required section, so once its
    placeholders are treated as content the body lints clean. We assert the
    template at least contains each required heading."""
    tmpl = body_template("finding")
    low = tmpl.lower()
    assert "## summary" in low
    assert "## reproduction" in low
    assert "## impact" in low
    assert "## remediation" in low


def test_body_template_unknown_kind_is_empty() -> None:
    assert body_template("raw") == ""
    assert body_template("nope") == ""
