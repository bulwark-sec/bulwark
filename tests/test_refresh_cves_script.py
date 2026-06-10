"""Tests for scripts/refresh_cves.py — NVD feed parser.

The script lives outside the package, so we import it via runpy on
demand. Tests stub urllib.request.urlopen so nothing hits the network.
"""
from __future__ import annotations

import importlib.util
import json
import pathlib
from io import BytesIO
from types import ModuleType
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

_SCRIPT_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "scripts" / "refresh_cves.py"
)


@pytest.fixture
def refresh_module() -> ModuleType:
    """Load scripts/refresh_cves.py as an ad-hoc module so tests can call
    its functions directly without invoking the CLI."""
    spec = importlib.util.spec_from_file_location("refresh_cves", _SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# Minimal NVD-like payload covering everything _parse_cve looks at.
_FAKE_NVD_PAYLOAD = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2099-0001",
                "published": "2099-04-01T10:00:00.000",
                "descriptions": [
                    {"lang": "en", "value": "Critical remote code execution in MyApp."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 9.8,
                                "baseSeverity": "CRITICAL",
                            },
                        },
                    ],
                },
                "references": [
                    {"url": "https://example.test/advisory-1",
                     "tags": ["Vendor Advisory"]},
                    {"url": "https://example.test/exploit-1",
                     "tags": ["Exploit"]},
                ],
            },
        },
        {
            "cve": {
                "id": "CVE-2099-0002",
                "published": "2099-05-15T12:00:00.000",
                "descriptions": [
                    {"lang": "en", "value": "Medium-impact disclosure bug."},
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 5.5,
                                "baseSeverity": "MEDIUM",
                            },
                        },
                    ],
                },
                "references": [
                    {"url": "https://example.test/advisory-2", "tags": []},
                ],
            },
        },
    ],
}


def _stub_urlopen(payload: dict[str, Any]) -> MagicMock:
    """Return a context-manager-like object with .read() returning JSON bytes."""
    body = json.dumps(payload).encode()
    ctx = MagicMock()
    ctx.__enter__ = MagicMock(return_value=BytesIO(body))
    ctx.__exit__ = MagicMock(return_value=False)
    return ctx


# ---------------------------------------------------------------------------
# fetch_cves_for
# ---------------------------------------------------------------------------

def test_fetch_returns_records_sorted_by_severity(refresh_module: ModuleType) -> None:
    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        records = refresh_module.fetch_cves_for("cpe:2.3:a:vendor:product")
    assert [r["id"] for r in records] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert records[0]["severity"] == "critical"
    assert records[1]["severity"] == "medium"


def test_fetch_truncates_to_top_n(refresh_module: ModuleType) -> None:
    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        records = refresh_module.fetch_cves_for(
            "cpe:2.3:a:vendor:product", top_n=1,
        )
    assert len(records) == 1
    assert records[0]["id"] == "CVE-2099-0001"


def test_fetch_prefers_vendor_advisory_reference(refresh_module: ModuleType) -> None:
    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        records = refresh_module.fetch_cves_for("cpe:2.3:a:vendor:product")
    crit = next(r for r in records if r["id"] == "CVE-2099-0001")
    assert crit["poc_pointer"] == "https://example.test/advisory-1"


def test_fetch_extracts_published_date_as_iso(refresh_module: ModuleType) -> None:
    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        records = refresh_module.fetch_cves_for("cpe:2.3:a:vendor:product")
    assert records[0]["published_at"] == "2099-04-01"


def test_fetch_drops_records_missing_summary(refresh_module: ModuleType) -> None:
    payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2099-0003",
                    "descriptions": [],   # empty → dropped
                    "metrics": {},
                    "references": [],
                },
            },
        ],
    }
    with patch("urllib.request.urlopen", return_value=_stub_urlopen(payload)):
        records = refresh_module.fetch_cves_for("cpe:2.3:a:vendor:product")
    assert records == []


# ---------------------------------------------------------------------------
# refresh_component (writes + backup)
# ---------------------------------------------------------------------------

def test_refresh_component_writes_file_and_backs_up(
    refresh_module: ModuleType,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(refresh_module, "CVES_DIR", tmp_path)
    target = tmp_path / "myapp.json"
    target.write_text(json.dumps({
        "component": "myapp",
        "aliases": ["myapp"],
        "summary": "existing summary",
        "cves": [{"id": "OLD-0001", "severity": "low", "summary": "x"}],
    }))

    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        written = refresh_module.refresh_component(
            "myapp", cpe_prefix="cpe:2.3:a:vendor:product",
        )

    assert written == target
    payload = json.loads(target.read_text())
    assert payload["component"] == "myapp"
    # Existing aliases + summary preserved when not overridden.
    assert payload["aliases"] == ["myapp"]
    assert payload["summary"] == "existing summary"
    # The CVEs were replaced.
    cve_ids = [c["id"] for c in payload["cves"]]
    assert cve_ids == ["CVE-2099-0001", "CVE-2099-0002"]
    # Backup exists with the old contents.
    backup = tmp_path / "myapp.json.bak"
    assert backup.exists()
    assert json.loads(backup.read_text())["cves"][0]["id"] == "OLD-0001"


def test_refresh_component_creates_new_file_when_missing(
    refresh_module: ModuleType,
    tmp_path: pathlib.Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(refresh_module, "CVES_DIR", tmp_path)
    target = tmp_path / "freshapp.json"
    assert not target.exists()

    with patch("urllib.request.urlopen", return_value=_stub_urlopen(_FAKE_NVD_PAYLOAD)):
        refresh_module.refresh_component(
            "freshapp",
            cpe_prefix="cpe:2.3:a:vendor:product",
            aliases=["freshapp", "fresh"],
            summary="ad-hoc summary",
        )
    payload = json.loads(target.read_text())
    assert payload["aliases"] == ["freshapp", "fresh"]
    assert payload["summary"] == "ad-hoc summary"
