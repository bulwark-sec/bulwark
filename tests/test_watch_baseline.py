"""Tests for the watch-mode baseline + diff machinery."""
from datetime import UTC, datetime
from pathlib import Path

from hellhound.watch.baseline import (
    Baseline,
    WatchDiff,
    diff_baselines,
    diff_is_empty,
    load_baseline,
    save_baseline,
)


def _b(
    *,
    subdomains: list[str] | None = None,
    open_ports: dict[str, list[int]] | None = None,
    banners: dict[str, str] | None = None,
) -> Baseline:
    return Baseline(
        target="acme.com",
        captured_at=datetime(2026, 5, 21, 22, 0, tzinfo=UTC),
        subdomains=subdomains or [],
        open_ports=open_ports or {},
        banners=banners or {},
    )


# --- Persistence -------------------------------------------------------


def test_load_baseline_returns_none_when_file_missing(tmp_path: Path) -> None:
    assert load_baseline(tmp_path / "nope.json") is None


def test_save_then_load_roundtrip_preserves_all_fields(tmp_path: Path) -> None:
    original = _b(
        subdomains=["api.acme.com", "blog.acme.com"],
        open_ports={"api.acme.com": [80, 443], "blog.acme.com": [443]},
        banners={"api.acme.com:443": "nginx/1.22.1"},
    )
    p = tmp_path / "baseline.json"
    save_baseline(p, original)
    loaded = load_baseline(p)
    assert loaded is not None
    assert loaded.target == "acme.com"
    assert loaded.subdomains == ["api.acme.com", "blog.acme.com"]
    assert loaded.open_ports == {"api.acme.com": [80, 443], "blog.acme.com": [443]}
    assert loaded.banners == {"api.acme.com:443": "nginx/1.22.1"}


def test_load_baseline_returns_none_on_garbage_file(tmp_path: Path) -> None:
    """A corrupt baseline should not crash watch — treat as 'no baseline'."""
    p = tmp_path / "broken.json"
    p.write_text("{not json")
    assert load_baseline(p) is None


def test_save_baseline_creates_parent_dir(tmp_path: Path) -> None:
    """First-run write into ~/.hellhound/watch/<target>/ must work without
    the operator pre-creating the directory tree."""
    nested = tmp_path / "a" / "b" / "c" / "baseline.json"
    save_baseline(nested, _b(subdomains=["x.acme.com"]))
    assert nested.exists()


# --- diff_baselines ----------------------------------------------------


def test_diff_finds_new_subdomain() -> None:
    old = _b(subdomains=["api.acme.com"])
    new = _b(subdomains=["api.acme.com", "staging.acme.com"])
    d = diff_baselines(old, new)
    assert d.added_subdomains == ["staging.acme.com"]
    assert d.removed_subdomains == []


def test_diff_finds_removed_subdomain() -> None:
    old = _b(subdomains=["api.acme.com", "old.acme.com"])
    new = _b(subdomains=["api.acme.com"])
    d = diff_baselines(old, new)
    assert d.added_subdomains == []
    assert d.removed_subdomains == ["old.acme.com"]


def test_diff_finds_new_open_port_on_known_host() -> None:
    old = _b(open_ports={"api.acme.com": [443]})
    new = _b(open_ports={"api.acme.com": [443, 8080]})
    d = diff_baselines(old, new)
    assert d.added_ports == {"api.acme.com": [8080]}
    assert d.removed_ports == {}


def test_diff_finds_ports_for_newly_discovered_host() -> None:
    """A whole new host with open ports → ports go in added_ports too."""
    old = _b(open_ports={})
    new = _b(open_ports={"new.acme.com": [22, 443]})
    d = diff_baselines(old, new)
    assert d.added_ports == {"new.acme.com": [22, 443]}


def test_diff_finds_closed_port() -> None:
    old = _b(open_ports={"api.acme.com": [80, 443]})
    new = _b(open_ports={"api.acme.com": [443]})
    d = diff_baselines(old, new)
    assert d.removed_ports == {"api.acme.com": [80]}


def test_diff_detects_banner_change_indicating_version_bump() -> None:
    old = _b(banners={"api.acme.com:443": "nginx/1.22.1"})
    new = _b(banners={"api.acme.com:443": "nginx/1.24.0"})
    d = diff_baselines(old, new)
    assert d.changed_banners == {
        "api.acme.com:443": ("nginx/1.22.1", "nginx/1.24.0")
    }


def test_diff_ignores_banner_when_value_unchanged() -> None:
    old = _b(banners={"api.acme.com:443": "nginx/1.22.1"})
    new = _b(banners={"api.acme.com:443": "nginx/1.22.1"})
    d = diff_baselines(old, new)
    assert d.changed_banners == {}


def test_diff_returns_empty_when_nothing_changed() -> None:
    snap = _b(
        subdomains=["api.acme.com"],
        open_ports={"api.acme.com": [443]},
        banners={"api.acme.com:443": "nginx/1.22"},
    )
    d = diff_baselines(snap, snap)
    assert d.added_subdomains == [] and d.removed_subdomains == []
    assert d.added_ports == {} and d.removed_ports == {}
    assert d.changed_banners == {}


# --- diff_is_empty -----------------------------------------------------


def test_diff_is_empty_true_for_no_changes() -> None:
    d = WatchDiff(
        added_subdomains=[], removed_subdomains=[],
        added_ports={}, removed_ports={}, changed_banners={},
    )
    assert diff_is_empty(d) is True


def test_diff_is_empty_false_when_any_axis_has_changes() -> None:
    for kwargs in (
        {"added_subdomains": ["x.test"]},
        {"removed_subdomains": ["y.test"]},
        {"added_ports": {"x.test": [22]}},
        {"removed_ports": {"x.test": [22]}},
        {"changed_banners": {"x.test:80": ("a", "b")}},
    ):
        d = WatchDiff(**kwargs)
        assert diff_is_empty(d) is False, kwargs
