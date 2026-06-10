"""Mirth Connect is in the CVE catalog — the gap that left the live 4.4.0 run
blind to CVE-2023-43208 (the box's real pre-auth RCE path).

Mirth Connect 4.4.0 must surface CVE-2023-43208 (patched 4.4.1) but NOT
CVE-2023-37679 (patched 4.4.0), and a patched 4.4.1 must surface neither.
"""
from hellhound.data.cve_catalog import known_components, lookup


def test_mirth_is_a_known_component() -> None:
    assert "mirth connect" in known_components()


def test_mirth_alias_resolves() -> None:
    res = lookup("mirth", "4.4.0")
    assert res.component_known
    assert res.component == "mirth connect"


def test_box_stack_4_4_0_flags_cve_2023_43208() -> None:
    res = lookup("Mirth Connect", "4.4.0")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2023-43208" in ids
    rce = next(m for m in res.matches if m.cve_id == "CVE-2023-43208")
    assert rce.severity == "critical"
    assert rce.exploit_pointer == "exploit/multi/http/mirth_connect_cve_2023_43208"


def test_4_4_0_does_not_flag_already_patched_37679() -> None:
    """37679 was fixed in 4.4.0, so 4.4.0 itself must not be flagged for it
    (only 43208, the incomplete-patch bypass, still applies)."""
    res = lookup("Mirth Connect", "4.4.0")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2023-37679" not in ids


def test_old_4_3_0_flags_both_rces() -> None:
    res = lookup("mirth", "4.3.0")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2023-43208" in ids
    assert "CVE-2023-37679" in ids


def test_patched_4_4_1_flags_neither() -> None:
    res = lookup("mirth connect", "4.4.1")
    ids = {m.cve_id for m in res.matches}
    assert "CVE-2023-43208" not in ids
    assert "CVE-2023-37679" not in ids


def test_case_insensitive_component() -> None:
    assert lookup("MIRTH CONNECT", "4.4.0").component_known
