"""write_note / update_note append a SOFT body-structure advisory.

The note is always saved (body lint never blocks). The handler appends a
human-readable nudge to the tool result so the agent can strengthen the
note's report sections with update_note. The hard frontmatter gate is
unaffected.
"""
from pathlib import Path

from hellhound.agent.tools import dispatch_tool
from hellhound.audit.log import AuditLog
from hellhound.vault.schema import Finding, ObservationEvidence, serialize_note
from hellhound.vault.store import Vault

_FINDING_FM = {
    "id": "F-001",
    "title": "SQLi in /search",
    "host": "h.htb",
    "port": 443,
    "cvss": 7.5,
    "status": "candidate",
    "evidence": [{"kind": "observation", "text": "reflected SQL error"}],
}

_FULL_BODY = (
    "## Summary\ns\n\n## Reproduction\nr\n\n## Impact\ni\n\n## Remediation\nm\n"
)


def _make_vault(tmp_path: Path) -> Vault:
    root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (root / sub).mkdir(parents=True)
    (root / "INDEX.md").write_text("# Empty\n")
    return Vault(root)


def test_write_finding_incomplete_body_returns_soft_advisory(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    result, is_err = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-x.md", "kind": "finding",
            "frontmatter": _FINDING_FM, "body": "## Summary\njust a summary\n",
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err  # the write still succeeded
    assert "body structure is incomplete" in result.lower()
    assert "remediation" in result.lower()
    assert len(vault.list_notes("findings")) == 1  # saved despite the warning


def test_write_finding_full_body_has_no_advisory(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    result, is_err = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-x.md", "kind": "finding",
            "frontmatter": _FINDING_FM, "body": _FULL_BODY,
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err
    assert "incomplete" not in result.lower()


def test_write_raw_note_never_advises(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    result, is_err = dispatch_tool(
        "write_note",
        {"path": "notes/scratch.md", "kind": "raw", "frontmatter": {}, "body": "whatever"},
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err
    assert "incomplete" not in result.lower()


def test_hard_frontmatter_gate_still_blocks(tmp_path: Path) -> None:
    """Body lint is soft, but the frontmatter completeness gate stays hard:
    an empty-evidence finding is NOT saved, regardless of body."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    fm = dict(_FINDING_FM)
    fm["evidence"] = []
    result, is_err = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-x.md", "kind": "finding",
            "frontmatter": fm, "body": _FULL_BODY,
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert is_err
    assert "not saved" in result.lower()
    assert len(vault.list_notes("findings")) == 0


def test_update_note_incomplete_body_advises(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    f = Finding(
        id="F-001", title="x", host="h.htb", port=443, cvss=7.5,
        status="candidate", evidence=[ObservationEvidence(text="e")],
    )
    vault.write_note("findings/F-001-x.md", f, serialize_note(f, _FULL_BODY))

    result, is_err = dispatch_tool(
        "update_note",
        {
            "path": "findings/F-001-x.md", "kind": "finding",
            "body": "## Summary\nonly a summary now\n",
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err
    assert "incomplete" in result.lower()


def test_update_note_frontmatter_only_no_advisory(tmp_path: Path) -> None:
    """Body unchanged (no body arg) → no body lint, no advisory."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    f = Finding(
        id="F-001", title="x", host="h.htb", port=443, cvss=7.5,
        status="candidate", evidence=[ObservationEvidence(text="e")],
    )
    vault.write_note("findings/F-001-x.md", f, serialize_note(f, "## Summary\ns\n"))

    result, is_err = dispatch_tool(
        "update_note",
        {
            "path": "findings/F-001-x.md", "kind": "finding",
            "frontmatter_patch": {"cvss": 8.0},
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err
    assert "incomplete" not in result.lower()
