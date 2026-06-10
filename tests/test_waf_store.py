"""Tests for the WAF-bypasses lessons store."""
from pathlib import Path

from hellhound.lessons.waf_store import (
    WafBypass,
    load_waf_bypasses,
    recall_bypass,
    write_waf_bypass,
)


def _wb(
    *,
    waf: str = "cloudflare",
    technique: str = "double_url_encode",
    payload_kind: str = "sqli",
    example: str = "1' OR '1'='1",
    engagement: str = "eng-001",
    ts: str = "2026-05-21T22:00:00+00:00",
) -> WafBypass:
    return WafBypass(
        waf_signature=waf,
        technique=technique,
        payload_kind=payload_kind,
        example_payload=example,
        engagement=engagement,
        ts=ts,
    )


# --- write + load roundtrip --------------------------------------------


def test_load_returns_empty_when_file_missing(tmp_path: Path) -> None:
    assert load_waf_bypasses(tmp_path / "missing.jsonl") == []


def test_write_then_load_roundtrip_preserves_all_fields(tmp_path: Path) -> None:
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb())
    loaded = load_waf_bypasses(path)
    assert len(loaded) == 1
    assert loaded[0].waf_signature == "cloudflare"
    assert loaded[0].technique == "double_url_encode"
    assert loaded[0].payload_kind == "sqli"


def test_write_appends_multiple_entries_one_per_line(tmp_path: Path) -> None:
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb(waf="cloudflare"))
    write_waf_bypass(path, _wb(waf="akamai", technique="mixed_case"))
    loaded = load_waf_bypasses(path)
    assert len(loaded) == 2
    assert {b.waf_signature for b in loaded} == {"cloudflare", "akamai"}


def test_load_skips_corrupted_jsonl_lines(tmp_path: Path) -> None:
    """One bad line must not crash the loader — drop it, keep the rest."""
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb(waf="cloudflare"))
    with path.open("a") as f:
        f.write("{not json}\n")
    write_waf_bypass(path, _wb(waf="akamai", technique="tab_separator"))
    loaded = load_waf_bypasses(path)
    assert len(loaded) == 2
    assert {b.waf_signature for b in loaded} == {"cloudflare", "akamai"}


def test_write_creates_parent_dir(tmp_path: Path) -> None:
    nested = tmp_path / "a" / "b" / "waf.jsonl"
    write_waf_bypass(nested, _wb())
    assert nested.exists()


# --- recall_bypass ------------------------------------------------------


def test_recall_returns_match_for_exact_waf_and_payload_kind(
    tmp_path: Path,
) -> None:
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb(waf="cloudflare", payload_kind="sqli",
                                technique="double_url_encode"))
    write_waf_bypass(path, _wb(waf="akamai", payload_kind="sqli",
                                technique="mixed_case"))
    hit = recall_bypass(path, waf_signature="cloudflare", payload_kind="sqli")
    assert hit is not None
    assert hit.technique == "double_url_encode"


def test_recall_returns_none_when_no_match(tmp_path: Path) -> None:
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb(waf="cloudflare", payload_kind="sqli"))
    assert recall_bypass(path, waf_signature="akamai", payload_kind="sqli") is None
    assert recall_bypass(path, waf_signature="cloudflare", payload_kind="xss") is None


def test_recall_returns_most_recent_when_multiple_candidates(
    tmp_path: Path,
) -> None:
    """Same (waf, kind) seen twice → return the freshest by ts."""
    path = tmp_path / "waf.jsonl"
    write_waf_bypass(path, _wb(waf="cloudflare", technique="url_encode",
                                ts="2026-01-01T00:00:00+00:00"))
    write_waf_bypass(path, _wb(waf="cloudflare", technique="double_url_encode",
                                ts="2026-05-21T22:00:00+00:00"))
    hit = recall_bypass(path, waf_signature="cloudflare", payload_kind="sqli")
    assert hit is not None
    assert hit.technique == "double_url_encode"


def test_recall_returns_none_when_file_missing(tmp_path: Path) -> None:
    assert recall_bypass(
        tmp_path / "nope.jsonl",
        waf_signature="cloudflare",
        payload_kind="sqli",
    ) is None
