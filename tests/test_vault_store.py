"""Tests for Vault store: write/read/update/list/search."""
from pathlib import Path

import pytest

from hellhound.vault.schema import Finding, Host
from hellhound.vault.store import Vault


def test_write_then_read_finding(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    f = Finding(
        id="F-001",
        title="exposed-git",
        host="acme.com",
        port=443,
        cvss=5.3,
        status="confirmed",
    )
    path = v.write_note("findings/F-001-exposed-git.md", f, body="`.git` directory exposed.")
    assert path.exists()

    loaded_meta, loaded_body = v.read_note("findings/F-001-exposed-git.md", Finding)
    assert loaded_meta.id == "F-001"
    assert loaded_body.strip() == "`.git` directory exposed."


def test_list_returns_relative_paths(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "hosts/sub.acme.com.md",
        Host(hostname="sub.acme.com", ip="1.2.3.4", alive=True),
        body="",
    )
    v.write_note(
        "hosts/api.acme.com.md",
        Host(hostname="api.acme.com", ip="1.2.3.5", alive=True),
        body="",
    )
    paths = sorted(v.list_notes("hosts"))
    assert paths == ["hosts/api.acme.com.md", "hosts/sub.acme.com.md"]


def test_write_outside_vault_rejected(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    with pytest.raises(ValueError, match="outside vault"):
        v.write_note(
            "../escape.md",
            Host(hostname="x"),
            body="",
        )


def test_read_missing_raises(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    with pytest.raises(FileNotFoundError):
        v.read_note("findings/does-not-exist.md", Finding)


def test_search_returns_matching_paths(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="SQLi", host="a", port=80, cvss=9.0, status="confirmed"),
        body="found via sqlmap union select",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(id="F-002", title="XSS", host="a", port=80, cvss=6.0, status="candidate"),
        body="reflected on /search",
    )
    hits = v.search("sqlmap")
    assert "findings/F-001.md" in hits
    assert "findings/F-002.md" not in hits


def test_rebuild_index_lists_findings(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(
            id="F-001",
            title="SQLi in login",
            host="acme.com",
            port=443,
            cvss=8.1,
            status="confirmed",
        ),
        body="",
    )
    v.write_note(
        "findings/F-002.md",
        Finding(
            id="F-002",
            title="XSS reflected",
            host="acme.com",
            port=443,
            cvss=6.1,
            status="candidate",
        ),
        body="",
    )
    v.write_note(
        "hosts/acme.com.md",
        Host(hostname="acme.com", ip="1.1.1.1", alive=True),
        body="",
    )
    v.rebuild_index()
    idx = (tmp_vault / "INDEX.md").read_text()
    assert "F-001" in idx
    assert "SQLi in login" in idx
    assert "8.1" in idx
    assert "F-002" in idx
    assert "1 host" in idx or "1 hosts" in idx
