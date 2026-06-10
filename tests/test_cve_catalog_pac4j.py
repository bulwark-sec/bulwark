"""pac4j is in the CVE catalog — the gap that left the Principal run blind.

pac4j-jwt 6.0.3 (the box's stack) must surface CVE-2026-29000 (the JWE-wrapped
PlainJWT auth bypass), and a patched 6.3.3 must not.
"""
from hellhound.data.cve_catalog import known_components, lookup


def test_pac4j_is_a_known_component() -> None:
    assert "pac4j" in known_components()


def test_pac4j_jwt_alias_resolves() -> None:
    res = lookup("pac4j-jwt", "6.0.3")
    assert res.component_known
    assert res.component == "pac4j"


def test_principal_stack_6_0_3_flags_cve_2026_29000() -> None:
    res = lookup("pac4j-jwt", "6.0.3")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2026-29000" in ids
    crit = next(m for m in res.matches if m.cve_id == "CVE-2026-29000")
    assert crit.severity == "critical"


def test_patched_6_3_3_does_not_flag_the_bypass() -> None:
    res = lookup("pac4j", "6.3.3")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2026-29000" not in ids


def test_patched_5x_branch_not_false_flagged_by_6x_range() -> None:
    """5.8.0 is patched in the 5.x line; the 6.x-scoped range must not flag it."""
    res = lookup("pac4j", "5.8.0")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2026-29000" not in ids


def test_old_3x_flags_deserialization() -> None:
    res = lookup("pac4j-core", "3.9.0")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2023-25581" in ids


def test_case_insensitive_component() -> None:
    assert lookup("PAC4J-JWT", "6.0.3").component_known
