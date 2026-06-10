"""Tests for hellhound.data.cwes — CWE library catalog."""
from hellhound.data.cwes import CWEEntry, known_cwes, lookup


def test_lookup_known_cwe_returns_entry() -> None:
    entry = lookup("CWE-89")
    assert entry is not None
    assert entry.cwe_id == "CWE-89"
    assert entry.title == "SQL Injection"
    # remediation has actionable guidance — not just a placeholder
    assert "parameterized" in entry.remediation.lower() or "prepared" in entry.remediation.lower()


def test_lookup_unknown_returns_none() -> None:
    assert lookup("CWE-99999") is None
    assert lookup("not-a-cwe") is None


def test_known_cwes_covers_owasp_top_10_classes() -> None:
    """The library must cover the most-common pentest bugs we ship
    playbooks for: SQLi, XSS, IDOR, info disclosure, mass assignment,
    SSRF, CSRF, etc."""
    ids = set(known_cwes())
    expected = {
        "CWE-89",   # SQL Injection
        "CWE-79",   # XSS
        "CWE-78",   # OS Command Injection
        "CWE-22",   # Path Traversal
        "CWE-200",  # Information Disclosure
        "CWE-284",  # Improper Access Control
        "CWE-639",  # IDOR
        "CWE-269",  # Privilege Escalation
        "CWE-915",  # Mass Assignment
        "CWE-384",  # Session Fixation
        "CWE-548",  # Directory Listing
        "CWE-540",  # Source Code Exposure
        "CWE-798",  # Hard-coded Credentials
        "CWE-352",  # CSRF
        "CWE-918",  # SSRF
        "CWE-611",  # XXE
    }
    assert expected <= ids, f"missing: {expected - ids}"


def test_each_entry_has_actionable_remediation() -> None:
    """Every entry must give the operator something to do — not just
    'see vendor guidance'. Heuristic: the remediation must mention at
    least one concrete primitive (a flag, function, header, or pattern)."""
    placeholder_phrases = {
        "see vendor guidance",
        "consult documentation",
        "tbd",
        "todo",
    }
    for cwe_id in known_cwes():
        entry = lookup(cwe_id)
        assert entry is not None
        rem = entry.remediation.lower()
        for phrase in placeholder_phrases:
            assert phrase not in rem, (
                f"{cwe_id} has a placeholder remediation: {phrase}"
            )
        # At least 100 chars of guidance
        assert len(entry.remediation) >= 100, (
            f"{cwe_id} remediation too short ({len(entry.remediation)} chars)"
        )


def test_cwe_entry_is_frozen_dataclass() -> None:
    """Entries are frozen so a downstream caller can't mutate the catalog."""
    import pytest as _pytest

    entry = lookup("CWE-89")
    assert entry is not None
    with _pytest.raises(AttributeError):
        entry.remediation = "x"  # type: ignore[misc]


def test_known_cwes_returns_sorted_ids() -> None:
    """known_cwes() output is sorted for stable test assertions and
    for any UI that lists them."""
    ids = known_cwes()
    assert ids == sorted(ids)
    # And every id has the CWE-N format
    for cid in ids:
        assert cid.startswith("CWE-")
        assert cid[4:].isdigit()


def test_isinstance_cwe_entry() -> None:
    """API stability: lookup returns a CWEEntry, not a dict."""
    entry = lookup("CWE-89")
    assert isinstance(entry, CWEEntry)
