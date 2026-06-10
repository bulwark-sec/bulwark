"""R1: vault tools tolerate imprecise note references.

Models routinely call read_note("F-001") or recall("F-001") with a bare
finding ID instead of the real slug (findings/F-001-ftp-anonymous.md).
The tools should fuzzy-resolve the reference, and on a true miss return a
"did you mean" hint instead of a dead-end FileNotFoundError. This is the
friction that produced a 27% error rate on the Devarea run.
"""
from pathlib import Path

from hellhound.agent.tools import _resolve_note_fuzzy, dispatch_tool
from hellhound.vault import Vault


def _seed(vault_dir: Path, rel: str, body: str = "note body") -> None:
    target = vault_dir / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(body)


# --- _resolve_note_fuzzy --------------------------------------------------


def test_resolve_note_fuzzy_exact_path_passthrough(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    v = Vault(tmp_vault)
    assert (
        _resolve_note_fuzzy(v, "findings/F-001-ftp-anonymous.md")
        == "findings/F-001-ftp-anonymous.md"
    )


def test_resolve_note_fuzzy_bare_id_matches_slug(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    v = Vault(tmp_vault)
    assert _resolve_note_fuzzy(v, "F-001") == "findings/F-001-ftp-anonymous.md"
    assert _resolve_note_fuzzy(v, "F-001.md") == "findings/F-001-ftp-anonymous.md"


def test_resolve_note_fuzzy_basename_without_dir(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    v = Vault(tmp_vault)
    assert (
        _resolve_note_fuzzy(v, "F-001-ftp-anonymous.md")
        == "findings/F-001-ftp-anonymous.md"
    )


def test_resolve_note_fuzzy_ambiguous_returns_none(tmp_vault: Path) -> None:
    # Two notes share the 'ftp-' stem prefix -> resolution is ambiguous,
    # so the resolver refuses to guess and lets the caller suggest both.
    _seed(tmp_vault, "notes/ftp-creds.md")
    _seed(tmp_vault, "notes/ftp-banner.md")
    v = Vault(tmp_vault)
    assert _resolve_note_fuzzy(v, "ftp") is None


def test_resolve_note_fuzzy_typo_resolves_via_finding_id(tmp_vault: Path) -> None:
    # Misspelled slug but a valid, unambiguous F-id -> resolve by id.
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    v = Vault(tmp_vault)
    assert (
        _resolve_note_fuzzy(v, "F-001-ftp-anonymus.md")
        == "findings/F-001-ftp-anonymous.md"
    )


def test_resolve_note_fuzzy_miss_returns_none(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    v = Vault(tmp_vault)
    assert _resolve_note_fuzzy(v, "F-999") is None


def test_resolve_note_fuzzy_rejects_path_escape(tmp_vault: Path) -> None:
    # Security boundary: never fuzz a path that escapes the vault root.
    v = Vault(tmp_vault)
    assert _resolve_note_fuzzy(v, "../../etc/passwd") is None


# --- read_note dispatch ---------------------------------------------------


def test_read_note_exact_path_still_works(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md", body="hello")
    content, is_error = dispatch_tool(
        "read_note", {"path": "findings/F-001-ftp-anonymous.md"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert content == "hello"


def test_read_note_resolves_bare_id(tmp_vault: Path) -> None:
    _seed(
        tmp_vault, "findings/F-001-ftp-anonymous.md",
        body="anonymous ftp login allowed",
    )
    content, is_error = dispatch_tool(
        "read_note", {"path": "F-001"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "anonymous ftp login allowed" in content


def test_read_note_miss_lists_suggestions(tmp_vault: Path) -> None:
    _seed(tmp_vault, "findings/F-001-ftp-anonymous.md")
    content, is_error = dispatch_tool(
        "read_note", {"path": "ftp-anon"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is True
    assert "not found" in content.lower()
    assert "F-001-ftp-anonymous.md" in content


# --- recall dispatch ------------------------------------------------------


def test_recall_zero_hits_appends_did_you_mean(tmp_vault: Path) -> None:
    _seed(
        tmp_vault, "findings/F-001-ftp-anonymous.md",
        body="anonymous ftp login",
    )
    content, is_error = dispatch_tool(
        "recall", {"query": "ftp-anon"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "did you mean" in content.lower()
    assert "F-001-ftp-anonymous.md" in content
