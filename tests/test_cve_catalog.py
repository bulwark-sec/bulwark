"""Tests for hellhound.data.cve_catalog — offline CVE lookup."""
import pytest

from hellhound.data.cve_catalog import (
    CVERecord,
    LookupResult,
    known_components,
    lookup,
)

# --- catalog discovery -------------------------------------------------


def test_known_components_returns_canonical_names() -> None:
    """Aliases must NOT appear in known_components() — only canonical."""
    components = known_components()
    # Canonical "express" is in; alias "expressjs" is not
    assert "express" in components
    assert "expressjs" not in components


def test_catalog_covers_initial_set() -> None:
    """Sprint v3.3 ships at least these 5 components; future sprints add more."""
    components = set(known_components())
    expected = {"express", "nginx", "apache-httpd", "php", "openssh"}
    assert expected <= components, f"missing: {expected - components}"


# --- alias matching ----------------------------------------------------


def test_alias_resolves_to_canonical_component() -> None:
    """The agent might pass 'expressjs' instead of 'express' — both should work."""
    result_canonical = lookup("express", "4.17.1")
    result_alias = lookup("expressjs", "4.17.1")
    # Same component name in the result, regardless of how it was queried
    assert result_canonical.component == result_alias.component == "express"
    assert len(result_canonical.matches) == len(result_alias.matches)


def test_alias_is_case_insensitive() -> None:
    result = lookup("Express", "4.17.1")
    assert result.component_known is True
    assert result.component == "express"


def test_apache_aliases_apache_httpd_and_httpd() -> None:
    """Apache is a tricky name — accept 'apache', 'httpd', 'apache-httpd'."""
    for alias in ("apache", "httpd", "apache-httpd", "apache2"):
        result = lookup(alias, "2.4.49")
        assert result.component_known is True, f"alias {alias!r} not resolved"


# --- version filtering -------------------------------------------------


def test_version_in_range_returns_match() -> None:
    """express 4.17.1 should match CVE-2022-24999 (fixed at 4.17.3)."""
    result = lookup("express", "4.17.1")
    cve_ids = {m.cve_id for m in result.matches}
    assert "CVE-2022-24999" in cve_ids


def test_version_above_fix_excludes_match() -> None:
    """express 4.20.0 should NOT match CVE-2022-24999 (fixed at 4.17.3)."""
    result = lookup("express", "4.20.0")
    cve_ids = {m.cve_id for m in result.matches}
    assert "CVE-2022-24999" not in cve_ids


def test_version_below_at_least_excludes_match() -> None:
    """A 5.x CVE on Express must not match a 4.x query."""
    result = lookup("express", "4.17.1")
    cve_ids = {m.cve_id for m in result.matches}
    # CVE-2024-43796 only affects 5.0.0-alpha.1+ < 5.0.0 — Express 4.x out of range
    assert "CVE-2024-43796" not in cve_ids


def test_version_at_fix_excludes_match() -> None:
    """At the fix version exactly, the CVE no longer applies."""
    result = lookup("express", "4.17.3")
    cve_ids = {m.cve_id for m in result.matches}
    assert "CVE-2022-24999" not in cve_ids


def test_unparseable_version_returns_all_with_unknown_flag() -> None:
    """An unparseable version (operator typed something weird) returns
    every CVE for the component AND flags version_unknown so the LLM
    knows the matches aren't filtered."""
    result = lookup("express", "not-a-version")
    assert result.version_unknown is True
    # All CVEs returned (no filter possible)
    assert len(result.matches) >= 4


# --- unknown component -------------------------------------------------


def test_unknown_component_returns_empty_with_flag() -> None:
    result = lookup("totally-fake-component", "1.0.0")
    assert result.component_known is False
    assert result.matches == []
    assert result.version_unknown is False


# --- result shape ------------------------------------------------------


def test_lookup_returns_lookup_result_dataclass() -> None:
    result = lookup("express", "4.17.1")
    assert isinstance(result, LookupResult)
    for match in result.matches:
        assert isinstance(match, CVERecord)


def test_matches_sorted_by_severity_critical_first() -> None:
    """Critical/high CVEs surface first so the agent prioritises them."""
    result = lookup("apache", "2.4.49")
    severities = [m.severity.lower() for m in result.matches]
    rank = {"critical": 0, "high": 1, "moderate": 2, "low": 3}
    ranks = [rank.get(s, 99) for s in severities]
    assert ranks == sorted(ranks), f"unsorted severity order: {severities}"


def test_match_carries_full_record() -> None:
    result = lookup("apache", "2.4.49")
    rce = next(m for m in result.matches if m.cve_id == "CVE-2021-41773")
    assert rce.severity == "critical"
    assert "path traversal" in rce.summary.lower()
    assert rce.affected_below == "2.4.50"
    assert rce.fixed_in == "2.4.50"
    assert rce.poc_pointer is not None and rce.poc_pointer.startswith("https://")


# --- frozen dataclasses ------------------------------------------------


def test_cve_record_is_frozen() -> None:
    result = lookup("express", "4.17.1")
    rec = result.matches[0]
    with pytest.raises(AttributeError):
        rec.severity = "critical"  # type: ignore[misc]


# --- new schema fields (v5.6 — S3 CVE catalog expansion) ----------------


def test_record_carries_optional_exploit_pointer_when_present() -> None:
    """log4j ships with searchsploit pointers — verify they round-trip."""
    result = lookup("log4j", "2.14.0")
    log4shell = next(m for m in result.matches if m.cve_id == "CVE-2021-44228")
    # exploit_pointer is optional but log4shell has one populated.
    assert log4shell.exploit_pointer == "50592"


def test_record_carries_optional_published_at_when_present() -> None:
    result = lookup("log4j", "2.14.0")
    log4shell = next(m for m in result.matches if m.cve_id == "CVE-2021-44228")
    assert log4shell.published_at == "2021-12-10"


def test_record_optional_fields_default_to_none() -> None:
    """Older catalog entries (express) don't include the new fields — they
    must still load without error, with the optional fields = None."""
    result = lookup("express", "4.17.1")
    # express.json was authored pre-v5.6 → none of the entries have
    # exploit_pointer / published_at populated.
    assert all(m.exploit_pointer is None for m in result.matches)
    assert all(m.published_at is None for m in result.matches)


# --- catalog coverage assertion -----------------------------------------


def test_catalog_covers_v5_6_expanded_set() -> None:
    """v5.6 ships at least these high-impact components; future sprints add more."""
    components = set(known_components())
    expected = {
        "log4j", "openssl", "spring-framework", "struts", "tomcat",
        "wordpress", "drupal", "joomla",
        "django", "flask", "laravel", "rails",
        "mysql", "postgresql", "mongodb", "redis", "elasticsearch",
        "docker", "kubernetes",
        "nodejs", "python",
        "confluence", "jenkins",
    }
    missing = expected - components
    assert not missing, f"missing in catalog: {missing}"


def test_catalog_total_cve_count_above_v5_5_baseline() -> None:
    """Sanity: the v5.6 catalog must dwarf the v5.5 catalog (was 20 CVEs)."""
    total = 0
    for component in known_components():
        # Pull every CVE for the component by querying an unparseable
        # version — that surfaces all records with version_unknown=True.
        total += len(lookup(component, "version-unknown-sentinel").matches)
    assert total >= 90, f"expected ≥90 CVEs across the catalog, got {total}"
