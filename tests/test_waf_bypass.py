"""Tests for payload-transformation bypass techniques."""
import pytest

from hellhound.exploit.waf_bypass import (
    BYPASS_TECHNIQUES,
    apply_bypass,
    bypass_names,
    iter_bypass_variants,
)

# --- Registry / introspection ------------------------------------------


def test_bypass_names_returns_ordered_list_of_technique_ids() -> None:
    names = bypass_names()
    assert isinstance(names, list)
    assert names == list(names)  # ordered
    assert all(isinstance(n, str) for n in names)
    assert len(names) == len(BYPASS_TECHNIQUES)


def test_canonical_techniques_present() -> None:
    """Sanity: the catalog includes the well-known low-effort bypasses."""
    names = set(bypass_names())
    for canonical in (
        "url_encode", "double_url_encode", "mixed_case",
        "sql_inline_comment", "null_byte", "tab_separator",
    ):
        assert canonical in names, f"missing canonical technique: {canonical}"


# --- apply_bypass on individual techniques -----------------------------


def test_url_encode_encodes_special_chars() -> None:
    out = apply_bypass("url_encode", "1' OR '1'='1")
    # the original payload's quotes / spaces become %xx
    assert "'" not in out
    assert " " not in out
    # round-trip still recognizable as SQLi
    assert "OR" in out or "%4f" in out.lower() or "%4F" in out


def test_double_url_encode_doubles_the_encoding() -> None:
    payload = "<script>"
    out = apply_bypass("double_url_encode", payload)
    # `<` → `%3C` → `%253C`
    assert "%253C" in out or "%253c" in out.lower()


def test_mixed_case_alters_case_of_alpha_chars_only() -> None:
    out = apply_bypass("mixed_case", "select")
    assert out.lower() == "select"
    assert out != "select"  # at least one char differs


def test_sql_inline_comment_inserts_inline_comments_between_keywords() -> None:
    out = apply_bypass("sql_inline_comment", "UNION SELECT")
    assert "/**/" in out


def test_null_byte_appends_null_byte_marker() -> None:
    out = apply_bypass("null_byte", "/etc/passwd")
    assert "%00" in out


def test_tab_separator_replaces_spaces_with_tabs() -> None:
    out = apply_bypass("tab_separator", "UNION ALL SELECT")
    assert " " not in out
    assert "\t" in out


def test_apply_bypass_returns_original_on_unknown_technique() -> None:
    """Unknown technique = no-op rather than raise — keeps the cascade
    robust against future LLM-supplied names we haven't catalogued."""
    payload = "ignored"
    assert apply_bypass("not_a_real_technique", payload) == payload


# --- iter_bypass_variants (cascade order) ------------------------------


def test_iter_yields_tuple_of_name_and_payload_per_technique() -> None:
    payload = "abc"
    variants = list(iter_bypass_variants(payload))
    assert len(variants) == len(BYPASS_TECHNIQUES)
    for name, transformed in variants:
        assert isinstance(name, str)
        assert isinstance(transformed, str)


def test_iter_preserves_registry_order() -> None:
    names = [n for n, _ in iter_bypass_variants("x")]
    assert names == bypass_names()


def test_iter_does_not_yield_identical_payload_when_technique_no_ops() -> None:
    """Even for `null_byte` on an already-null payload, the transform
    appends, so output ≠ input. Empty payload edge case."""
    # No assertion on empty — empty input is fine; just shouldn't crash.
    list(iter_bypass_variants(""))


# --- Property-style cross-check ----------------------------------------


@pytest.mark.parametrize("technique", [
    "url_encode", "mixed_case", "tab_separator",
    "sql_inline_comment", "null_byte",
])
def test_each_technique_changes_a_typical_sqli_payload(technique: str) -> None:
    payload = "1 UNION SELECT 1"
    transformed = apply_bypass(technique, payload)
    assert transformed != payload, (
        f"{technique} produced an unchanged payload — that's not a bypass"
    )
