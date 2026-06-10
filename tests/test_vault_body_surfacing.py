"""Body-structure lint is surfaced in INDEX.md and the vault API.

Soft check: notes are saved regardless, but an incomplete body is flagged so
an operator (and the Vault viewer) can see which notes aren't report-ready.
"""
from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.vault.schema import Finding, ObservationEvidence, serialize_note
from hellhound.vault.store import Vault
from hellhound.web.api.app import create_app

_FULL_BODY = (
    "## Summary\ns\n\n## Reproduction\nr\n\n## Impact\ni\n\n## Remediation\nm\n"
)
_THIN_BODY = "## Summary\nonly a summary\n"


def _finding(fid: str, cvss: float, title: str) -> Finding:
    return Finding(
        id=fid, title=title, host="h.htb", port=80, cvss=cvss,
        status="candidate", evidence=[ObservationEvidence(text="e")],
    )


def _make_vault(tmp_path: Path) -> Vault:
    root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (root / sub).mkdir(parents=True)
    return Vault(root)


# --- INDEX.md -----------------------------------------------------------


def test_rebuild_index_flags_incomplete_body(tmp_path: Path) -> None:
    v = _make_vault(tmp_path)
    v.write_note("findings/F-001-full.md", _finding("F-001", 9.0, "full"), _FULL_BODY)
    v.write_note("findings/F-002-thin.md", _finding("F-002", 5.0, "thin"), _THIN_BODY)
    v.rebuild_index()

    idx = (v.root / "INDEX.md").read_text()
    assert "| Body |" in idx
    assert "1 finding with an incomplete body" in idx
    rows = [ln for ln in idx.splitlines() if ln.startswith("| F-")]
    # Sorted by CVSS desc: F-001 (9.0, full) first, F-002 (5.0, thin) second.
    assert "F-001" in rows[0] and "ok" in rows[0]
    assert "F-002" in rows[1] and "incomplete" in rows[1]


def test_rebuild_index_no_incomplete_line_when_all_complete(tmp_path: Path) -> None:
    v = _make_vault(tmp_path)
    v.write_note("findings/F-001-full.md", _finding("F-001", 9.0, "full"), _FULL_BODY)
    v.rebuild_index()
    idx = (v.root / "INDEX.md").read_text()
    assert "incomplete body" not in idx


# --- API ----------------------------------------------------------------


def _make_engagement(engagements_dir: Path, name: str, files: dict[str, str]) -> None:
    vault = engagements_dir / name / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault / sub).mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = vault / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)


def test_findings_summary_reports_body_completeness(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "eng", {
        "findings/F-001-full.md": serialize_note(_finding("F-001", 9.0, "full"), _FULL_BODY),
        "findings/F-002-thin.md": serialize_note(_finding("F-002", 5.0, "thin"), _THIN_BODY),
    })
    client = TestClient(create_app(engagements_dir=tmp_path))
    resp = client.get("/api/vault/engagements/eng/findings-summary")
    assert resp.status_code == 200
    by_id = {f["id"]: f for f in resp.json()["findings"]}
    assert by_id["F-001"]["body_complete"] is True
    assert by_id["F-001"]["body_warnings"] == []
    assert by_id["F-002"]["body_complete"] is False
    assert any("remediation" in w.lower() for w in by_id["F-002"]["body_warnings"])


def test_read_file_reports_body_warnings_for_finding(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "eng", {
        "findings/F-002-thin.md": serialize_note(_finding("F-002", 5.0, "thin"), _THIN_BODY),
    })
    client = TestClient(create_app(engagements_dir=tmp_path))
    resp = client.get("/api/vault/engagements/eng/file", params={"rel": "findings/F-002-thin.md"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["body_complete"] is False
    assert any("impact" in w.lower() for w in data["body_warnings"])


def test_read_file_host_requires_summary(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "eng", {
        "hosts/h.md": "---\nhostname: h.htb\nip: 10.0.0.1\nalive: true\n---\njust prose, no headings\n",
    })
    client = TestClient(create_app(engagements_dir=tmp_path))
    resp = client.get("/api/vault/engagements/eng/file", params={"rel": "hosts/h.md"})
    assert resp.status_code == 200
    assert any("summary" in w.lower() for w in resp.json()["body_warnings"])


def test_read_file_raw_note_has_no_warnings(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "eng", {"notes/scratch.md": "whatever I want here\n"})
    client = TestClient(create_app(engagements_dir=tmp_path))
    resp = client.get("/api/vault/engagements/eng/file", params={"rel": "notes/scratch.md"})
    assert resp.status_code == 200
    assert resp.json()["body_warnings"] == []
    assert resp.json()["body_complete"] is True
