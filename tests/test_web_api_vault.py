"""Vault routes: list engagements, walk tree, read file with frontmatter."""

from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def _make_engagement(
    engagements_dir: Path, name: str, files: dict[str, str]
) -> Path:
    """Create engagements/<name>/vault/<...> with the given files. Returns the vault dir."""
    vault = engagements_dir / name / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault / sub).mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        target = vault / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
    return vault


def test_list_engagements_empty_when_dir_missing(tmp_path: Path) -> None:
    app = create_app(engagements_dir=tmp_path / "missing")
    client = TestClient(app)
    resp = client.get("/api/vault/engagements")
    assert resp.status_code == 200
    assert resp.json() == {"engagements": []}


def test_list_engagements_returns_dirs_with_vault(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "2026-05-13-foo", {"INDEX.md": "# foo\n"})
    _make_engagement(tmp_path, "2026-05-12-bar", {"INDEX.md": "# bar\n"})
    (tmp_path / "not-an-engagement").mkdir()

    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements")
    assert resp.status_code == 200
    names = [e["name"] for e in resp.json()["engagements"]]
    assert names == ["2026-05-12-bar", "2026-05-13-foo"]


def test_tree_lists_all_md_files(tmp_path: Path) -> None:
    _make_engagement(
        tmp_path,
        "2026-05-13-foo",
        {
            "INDEX.md": "# foo\n",
            "hosts/h-1.md": "---\nkind: host\n---\nbody\n",
            "findings/F-001.md": "---\nkind: finding\n---\n",
        },
    )
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements/2026-05-13-foo/tree")
    assert resp.status_code == 200
    body = resp.json()
    rels = sorted(e["rel"] for e in body["entries"])
    assert rels == ["INDEX.md", "findings/F-001.md", "hosts/h-1.md"]


def test_read_file_splits_frontmatter_and_body(tmp_path: Path) -> None:
    _make_engagement(
        tmp_path,
        "2026-05-13-foo",
        {
            "hosts/h-1.md": (
                "---\nkind: host\nip: 10.10.10.42\n---\n"
                "Detailed host notes here.\n"
            ),
        },
    )
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get(
        "/api/vault/engagements/2026-05-13-foo/file",
        params={"rel": "hosts/h-1.md"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["frontmatter"] == {"kind": "host", "ip": "10.10.10.42"}
    assert body["body"].startswith("Detailed host notes here.")
    assert body["raw"].startswith("---\n")


def test_read_file_without_frontmatter_returns_empty_dict(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "2026-05-13-foo", {"INDEX.md": "# raw\n"})
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get(
        "/api/vault/engagements/2026-05-13-foo/file",
        params={"rel": "INDEX.md"},
    )
    assert resp.status_code == 200
    assert resp.json()["frontmatter"] == {}


def test_read_file_rejects_path_traversal(tmp_path: Path) -> None:
    _make_engagement(tmp_path, "2026-05-13-foo", {"INDEX.md": "# foo\n"})
    (tmp_path / "secret.txt").write_text("hunter2")
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get(
        "/api/vault/engagements/2026-05-13-foo/file",
        params={"rel": "../../secret.txt"},
    )
    assert resp.status_code == 400


def test_read_file_404_for_unknown_engagement(tmp_path: Path) -> None:
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get(
        "/api/vault/engagements/does-not-exist/file",
        params={"rel": "INDEX.md"},
    )
    assert resp.status_code == 404


def test_findings_summary_returns_metadata(tmp_path: Path) -> None:
    _make_engagement(
        tmp_path,
        "eng",
        {
            "findings/F-001.md": (
                "---\nid: F-001\ntitle: SQLi\ncvss: 7.5\nstatus: confirmed\n---\nbody\n"
            ),
            "findings/F-002.md": (
                "---\nid: F-002\ntitle: CSRF\ncvss: 5.0\nstatus: candidate\n---\nbody\n"
            ),
        },
    )
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements/eng/findings-summary")
    assert resp.status_code == 200
    findings = resp.json()["findings"]
    by_id = {f["id"]: f for f in findings}
    assert by_id["F-001"]["title"] == "SQLi"
    assert by_id["F-001"]["cvss"] == 7.5
    assert by_id["F-001"]["status"] == "confirmed"
    assert by_id["F-001"]["is_chain"] is False
    assert by_id["F-001"]["parent_findings"] == []


def test_findings_summary_extracts_chain_parents(tmp_path: Path) -> None:
    _make_engagement(
        tmp_path,
        "eng",
        {
            "findings/F-001.md": "---\nid: F-001\ntitle: A\n---\n",
            "findings/F-002.md": "---\nid: F-002\ntitle: B\n---\n",
            # Chain finding — body matches the chain-reasoner format.
            "findings/F-003.md": (
                "---\nid: F-003\ntitle: '[CHAIN] A to B'\ncvss: 8.5\n---\n"
                "Auto-generated chain hypothesis from the chain reasoner — "
                "combines findings: F-001, F-002.\n\n## Reasoning\n\nfoo\n"
            ),
        },
    )
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements/eng/findings-summary")
    assert resp.status_code == 200
    chain = next(f for f in resp.json()["findings"] if f["id"] == "F-003")
    assert chain["is_chain"] is True
    assert chain["parent_findings"] == ["F-001", "F-002"]


def test_findings_summary_chain_parents_from_evidence(tmp_path: Path) -> None:
    # Real-world chain finding from the demo replay: body is short, the
    # parent IDs live in the frontmatter ObservationEvidence text.
    _make_engagement(
        tmp_path,
        "eng",
        {
            "findings/F-003.md": (
                "---\n"
                "id: F-003\n"
                "title: '[CHAIN] env disclosure -> S3 takeover'\n"
                "cvss: 9.8\n"
                "evidence:\n"
                "  - kind: observation\n"
                "    text: 'Chain combines findings F-001, F-002: reasoning.'\n"
                "---\n"
                "# [CHAIN] env disclosure -> S3 takeover\n\n"
                "Auto-generated chain hypothesis.\n"
            ),
        },
    )
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements/eng/findings-summary")
    assert resp.status_code == 200
    chain = next(f for f in resp.json()["findings"] if f["id"] == "F-003")
    assert chain["parent_findings"] == ["F-001", "F-002"]


def test_findings_summary_empty_when_findings_dir_missing(tmp_path: Path) -> None:
    # Vault exists but no findings/ subdir created.
    (tmp_path / "eng" / "vault").mkdir(parents=True)
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get("/api/vault/engagements/eng/findings-summary")
    assert resp.status_code == 200
    assert resp.json() == {"findings": []}


def test_read_file_rejects_engagement_name_traversal(tmp_path: Path) -> None:
    app = create_app(engagements_dir=tmp_path)
    client = TestClient(app)
    resp = client.get(
        "/api/vault/engagements/..%2Fetc/file",
        params={"rel": "INDEX.md"},
    )
    # FastAPI may auto-decode %2F to / which makes the path 422 (route mismatch)
    # or 400 if it reaches the handler. Either is correct — the request is rejected.
    assert resp.status_code in {400, 404, 422}
