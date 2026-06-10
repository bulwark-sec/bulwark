"""write_note dedups Findings by (host, port, normalized title).

A duplicate write returns a clear error pointing at the existing finding's
path so the LLM uses update_note instead of polluting the vault with N
F-IDs for the same vuln. Critical for long engagements where the LLM may
re-discover a finding after re-running recon."""

from pathlib import Path
from typing import Any

import pytest

from hellhound.agent.tools import dispatch_tool
from hellhound.audit.log import AuditLog
from hellhound.vault.schema import Finding, HttpRequestEvidence, serialize_note
from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    (vault_root / "INDEX.md").write_text("# Empty\n")
    return Vault(vault_root)


def _seed_finding(vault: Vault, *, fid: str, title: str, host: str, port: int = 443) -> str:
    f = Finding(
        id=fid, title=title, host=host, port=port, cvss=7.5, status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url="/x", status=200, excerpt="x")],
    )
    rel = f"findings/{fid}-seed.md"
    vault.write_note(rel, f, serialize_note(f, "seed body"))
    return rel


def _write_finding(
    vault: Vault, audit: AuditLog, *, fid: str, title: str, host: str, port: int = 443,
) -> tuple[str, bool]:
    return dispatch_tool(
        "write_note",
        {
            "path": f"findings/{fid}-new.md",
            "kind": "finding",
            "frontmatter": {
                "id": fid, "title": title, "host": host, "port": port, "cvss": 7.5,
                "status": "confirmed",
                "evidence": [{
                    "kind": "http_request", "method": "GET", "url": "/x",
                    "status": 200, "excerpt": "x",
                }],
            },
            "body": "# x\n\nbody",
        },
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )


def test_dedup_rejects_finding_with_same_host_port_title(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    _seed_finding(vault, fid="F-001", title="Exposed .env file", host="juice-shop.htb")

    result, is_err = _write_finding(
        vault, audit,
        fid="F-002",  # different ID but same vuln
        title="Exposed .env file",
        host="juice-shop.htb",
    )
    assert is_err
    assert "duplicate" in result.lower()
    assert "F-001" in result, "must point the LLM at the existing finding"
    assert "update_note" in result.lower(), "must suggest update_note"
    # Existing F-001 unchanged
    assert len(vault.list_notes("findings")) == 1


def test_dedup_normalizes_whitespace_and_case(tmp_path: Path) -> None:
    """The LLM may re-phrase a title slightly on re-discovery — still dedup."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    _seed_finding(vault, fid="F-001", title="Exposed .env File", host="juice-shop.htb")

    result, is_err = _write_finding(
        vault, audit,
        fid="F-002",
        title="exposed .env  file",  # different case + double space
        host="juice-shop.htb",
    )
    assert is_err
    assert "F-001" in result


def test_dedup_does_not_match_different_host(tmp_path: Path) -> None:
    """A genuinely new host gets its own F-ID — never block legitimate work."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    _seed_finding(vault, fid="F-001", title="Exposed .env file", host="juice-shop.htb")

    _, is_err = _write_finding(
        vault, audit,
        fid="F-002",
        title="Exposed .env file",
        host="api.juice-shop.htb",  # different host
    )
    assert not is_err
    assert len(vault.list_notes("findings")) == 2


def test_dedup_does_not_match_different_port(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    _seed_finding(vault, fid="F-001", title="SQL injection in login", host="x.htb", port=80)

    _, is_err = _write_finding(
        vault, audit,
        fid="F-002",
        title="SQL injection in login",
        host="x.htb",
        port=8080,
    )
    assert not is_err
    assert len(vault.list_notes("findings")) == 2


def test_dedup_skips_chain_findings(tmp_path: Path) -> None:
    """[CHAIN] findings are hypotheses combining N other findings — they
    don't dedup against the underlying ones, and may even repeat with
    different combinations."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    _seed_finding(vault, fid="F-001", title="[CHAIN] auth bypass + RCE", host="x.htb")

    result, is_err = _write_finding(
        vault, audit,
        fid="F-002",
        title="[CHAIN] auth bypass + RCE",  # same title — but allowed for chains
        host="x.htb",
    )
    assert not is_err, f"chains must not dedup, got: {result}"


@pytest.mark.parametrize("kind", ["host", "service", "credential", "raw"])
def test_dedup_only_applies_to_findings_not_other_kinds(
    tmp_path: Path, kind: str,
) -> None:
    """Non-finding writes go through unchanged — this dedup is finding-specific."""
    vault = _make_vault(tmp_path)
    audit = AuditLog(tmp_path / "audit.log")
    if kind == "host":
        fm: dict[str, Any] = {"hostname": "h.htb", "ip": "10.0.0.1", "alive": True}
        rel = "hosts/h.md"
    elif kind == "service":
        fm = {"host": "h.htb", "port": 80, "protocol": "tcp", "service": "http"}
        rel = "services/http-80.md"
    elif kind == "credential":
        fm = {
            "host": "h.htb", "service": "ssh", "username": "admin",
            "password": "x", "verified": False,
        }
        rel = "creds/admin.md"
    else:  # raw
        fm = {}
        rel = "notes/freeform.md"

    result, is_err = dispatch_tool(
        "write_note",
        {"path": rel, "kind": kind, "frontmatter": fm, "body": "x"},
        vault=vault, audit=audit, sandbox=None, scope_guard=None,
    )
    assert not is_err, f"{kind} dedup unexpectedly triggered: {result}"
