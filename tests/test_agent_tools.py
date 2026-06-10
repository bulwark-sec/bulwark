"""Tests for agent tool schemas and the dispatch_tool router."""
import hashlib
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.tools import TOOL_SCHEMAS, _profile_rank, _requires_profile_min, dispatch_tool
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import ScopeGuard
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault

# ----- Schema shape -----

def test_run_playbook_enum_matches_registry() -> None:
    """Anti-drift: the run_playbook enum must expose EVERY registered playbook.
    A stale hand-maintained enum hid 5 of 10 weaponization playbooks from the
    agent (lfi_exploit, creds_harvest, confirm_command_injection, ad_compromise,
    target_enum) — they existed but were uninvokable."""
    from hellhound.agent.playbooks import list_playbooks

    schema = next(t for t in TOOL_SCHEMAS if t.name == "run_playbook")
    enum = set(schema.input_schema["properties"]["name"]["enum"])
    assert enum == set(list_playbooks())
    for previously_hidden in (
        "lfi_exploit", "creds_harvest", "confirm_command_injection",
        "ad_compromise", "target_enum",
    ):
        assert previously_hidden in enum


def test_required_tools_present() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    expected = {
        "execute", "read_note", "write_note", "update_note", "list_notes", "search_vault"
    }
    assert expected <= names, f"missing: {expected - names}"


def test_execute_schema_has_cmd_string_required() -> None:
    schema = next(t for t in TOOL_SCHEMAS if t.name == "execute")
    props = schema.input_schema["properties"]
    assert props["cmd"]["type"] == "string"
    assert "cmd" in schema.input_schema["required"]


def test_write_note_schema_includes_credential_kind() -> None:
    """Audit cleanup added Credential. The write_note schema's enum must include it."""
    schema = next(t for t in TOOL_SCHEMAS if t.name == "write_note")
    kind_enum = schema.input_schema["properties"]["kind"]["enum"]
    assert {"finding", "host", "service", "credential", "raw"} == set(kind_enum)


def test_update_note_schema_present() -> None:
    schema = next(t for t in TOOL_SCHEMAS if t.name == "update_note")
    props = schema.input_schema["properties"]
    assert "path" in props
    assert "kind" in props
    # body OR frontmatter_patch (or both) — neither is required individually
    assert "path" in schema.input_schema["required"]
    assert "kind" in schema.input_schema["required"]


# ----- Dispatch routing -----

def test_dispatch_unknown_tool_raises_via_error_path() -> None:
    """Unknown tool surfaces as a tool error result (not Python exception),
    so the agent loop can show it to the LLM and continue."""
    content, is_error = dispatch_tool(
        "nope", {}, vault=None, sandbox=None, scope_guard=None, audit=None
    )
    assert is_error is True
    assert "unknown tool" in content.lower()


def test_dispatch_execute_routes_to_sandbox(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="alive\n", stderr="", exit_code=0, truncated=False
    )
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "execute",
        {"cmd": "curl https://acme.com"},
        vault=Vault(tmp_vault),
        sandbox=sandbox,
        scope_guard=scope,
        audit=audit,
    )
    sandbox.execute.assert_called_once()
    assert is_error is False
    assert "alive" in content


def test_dispatch_execute_blocks_out_of_scope(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "execute",
        {"cmd": "curl https://evil.com"},
        vault=Vault(tmp_vault),
        sandbox=sandbox,
        scope_guard=scope,
        audit=audit,
    )
    sandbox.execute.assert_not_called()
    assert is_error is True
    assert "scope violation" in content.lower()


def test_dispatch_execute_nonzero_exit_returns_is_error(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="connection refused", stderr="", exit_code=7, truncated=False
    )
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))

    content, is_error = dispatch_tool(
        "execute",
        {"cmd": "nmap acme.com"},
        vault=Vault(tmp_vault),
        sandbox=sandbox,
        scope_guard=scope,
        audit=None,
    )
    assert is_error is True
    assert "exit_code=7" in content


def test_dispatch_write_note_finding(tmp_vault: Path) -> None:
    """Legacy compat: a string evidence is accepted (auto-wrapped into
    one ObservationEvidence). The agent might still send the old form
    if it hasn't seen the new prompt section."""
    v = Vault(tmp_vault)
    _content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-sqli.md",
            "kind": "finding",
            "frontmatter": {
                "id": "F-001",
                "title": "SQLi in /login",
                "host": "acme.com",
                "port": 443,
                "cvss": 8.1,
                "status": "confirmed",
                "evidence": [
                    {
                        "kind": "command",
                        "cmd": "sqlmap -u 'https://acme.com/login' --batch",
                        "output_excerpt": "Parameter: username (POST) ... boolean-based blind",
                    },
                ],
            },
            "body": "Confirmed via sqlmap.",
        },
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert (tmp_vault / "findings" / "F-001-sqli.md").exists()


def test_dispatch_write_note_finding_with_structured_evidence(tmp_vault: Path) -> None:
    """New schema: agent sends evidence as a list of structured entries.
    Multi-signal corroboration goes through the dispatcher cleanly."""
    v = Vault(tmp_vault)
    _content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-002-sqli.md",
            "kind": "finding",
            "frontmatter": {
                "id": "F-002",
                "title": "SQLi in /search",
                "host": "172.18.0.2",
                "port": 3000,
                "cvss": 9.8,
                "status": "confirmed",
                "evidence": [
                    {
                        "kind": "http_request",
                        "method": "GET",
                        "url": "/rest/products/search?q=test'%20OR%201=1",
                        "status": 200,
                        "excerpt": "all 37 products returned",
                    },
                    {
                        "kind": "command",
                        "cmd": "sqlmap -u .../search?q=test --batch",
                        "output_excerpt": "Parameter: q (GET) — boolean-based blind",
                    },
                    {
                        "kind": "observation",
                        "text": "Reproduced via curl with %27%29%29 — same parser confused.",
                    },
                ],
            },
            "body": "Triple-corroborated SQLi.",
        },
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    target = tmp_vault / "findings" / "F-002-sqli.md"
    assert target.exists()
    # Round-trip: the persisted YAML preserves the structured evidence
    text = target.read_text()
    assert "kind: http_request" in text
    assert "kind: command" in text
    assert "kind: observation" in text


def test_dispatch_write_note_credential(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    _content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "creds/admin-default.md",
            "kind": "credential",
            "frontmatter": {
                "host": "acme.com",
                "service": "ssh",
                "username": "admin",
                "password": "admin",
                "source": "default-creds",
            },
            "body": "Default SSH creds work.",
        },
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert (tmp_vault / "creds" / "admin-default.md").exists()


def test_dispatch_write_note_invalid_frontmatter_returns_error(tmp_vault: Path) -> None:
    v = Vault(tmp_vault)
    _content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-x.md",
            "kind": "finding",
            "frontmatter": {"id": "F-x", "title": "x"},  # missing required fields
            "body": "",
        },
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is True


def test_dispatch_update_note_merges_frontmatter(tmp_vault: Path) -> None:
    from hellhound.vault import Finding
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="x", host="h", port=80, cvss=5.0, status="candidate"),
        body="initial",
    )
    _content, is_error = dispatch_tool(
        "update_note",
        {
            "path": "findings/F-001.md",
            "kind": "finding",
            "frontmatter_patch": {"status": "confirmed", "cvss": 9.1},
        },
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    meta, _ = v.read_note("findings/F-001.md", Finding)
    assert meta.status == "confirmed"
    assert meta.cvss == 9.1


def test_dispatch_read_note(tmp_vault: Path) -> None:
    from hellhound.vault import Host
    v = Vault(tmp_vault)
    v.write_note("hosts/h.md", Host(hostname="h"), body="some host")
    content, is_error = dispatch_tool(
        "read_note", {"path": "hosts/h.md"},
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "some host" in content


def test_dispatch_list_notes(tmp_vault: Path) -> None:
    from hellhound.vault import Host
    v = Vault(tmp_vault)
    v.write_note("hosts/a.md", Host(hostname="a"), body="")
    v.write_note("hosts/b.md", Host(hostname="b"), body="")
    content, is_error = dispatch_tool(
        "list_notes", {"subdir": "hosts"},
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "hosts/a.md" in content
    assert "hosts/b.md" in content


def test_dispatch_search_vault(tmp_vault: Path) -> None:
    from hellhound.vault import Finding
    v = Vault(tmp_vault)
    v.write_note(
        "findings/F-001.md",
        Finding(id="F-001", title="x", host="h", port=80, cvss=5.0, status="candidate"),
        body="found via sqlmap",
    )
    content, is_error = dispatch_tool(
        "search_vault", {"query": "sqlmap"},
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "F-001" in content


# ----- Audit log integration -----

def test_dispatch_records_call_and_result_in_audit(tmp_vault: Path) -> None:
    """Every dispatch must log BOTH tool.call AND tool.result (or error)."""
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="ok", stderr="", exit_code=0, truncated=False
    )
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    dispatch_tool(
        "execute", {"cmd": "curl acme.com"},
        vault=None, sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    entries = list(audit.iter_entries())
    events = [e["event"] for e in entries]
    assert "tool.call" in events
    assert "tool.result" in events


def test_dispatch_records_scope_violation_in_audit(tmp_vault: Path) -> None:
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    dispatch_tool(
        "execute", {"cmd": "curl evil.com"},
        vault=None, sandbox=MagicMock(), scope_guard=scope, audit=audit,
    )
    events = [e["event"] for e in audit.iter_entries()]
    assert "scope.violation" in events


def test_write_note_rejects_finding_with_empty_evidence(tmp_vault: Path) -> None:
    """A write_note for a Finding with empty evidence must return a tool.error."""
    v = Vault(tmp_vault)
    args = {
        "path": "findings/F-001.md",
        "kind": "finding",
        "frontmatter": {
            "id": "F-001",
            "title": "SQLi",
            "host": "x",
            "port": 80,
            "cvss": 7.5,
            "status": "confirmed",
            "evidence": "",
        },
        "body": "details",
    }
    content, is_error = dispatch_tool(
        "write_note", args,
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is True
    assert "incomplete" in content.lower()
    assert "evidence" in content.lower()
    # File must NOT exist on disk.
    assert not (tmp_vault / "findings" / "F-001.md").exists()


def test_write_note_rejects_host_with_alive_none(tmp_vault: Path) -> None:
    """A write_note for a Host without alive set must return a tool.error."""
    v = Vault(tmp_vault)
    args = {
        "path": "hosts/h.md",
        "kind": "host",
        "frontmatter": {"hostname": "h", "ip": "1.2.3.4"},
        "body": "",
    }
    content, is_error = dispatch_tool(
        "write_note", args,
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is True
    assert "alive" in content.lower()
    assert not (tmp_vault / "hosts" / "h.md").exists()


def test_write_note_accepts_complete_frontmatter_and_writes(tmp_vault: Path) -> None:
    """Happy path: a Finding with evidence is accepted and persisted."""
    v = Vault(tmp_vault)
    args = {
        "path": "findings/F-001.md",
        "kind": "finding",
        "frontmatter": {
            "id": "F-001",
            "title": "SQLi",
            "host": "x",
            "port": 80,
            "cvss": 7.5,
            "status": "confirmed",
            "evidence": [
                {
                    "kind": "http_request",
                    "method": "GET",
                    "url": "/search?q=' OR 1=1",
                    "status": 200,
                    "excerpt": "all rows returned",
                },
            ],
        },
        "body": "## PoC\nfull repro",
    }
    content, is_error = dispatch_tool(
        "write_note", args,
        vault=v, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "wrote" in content.lower()
    assert (tmp_vault / "findings" / "F-001.md").exists()
    # V0.5 strengthening: verify the body was actually persisted, not just
    # that the file exists.
    written = (tmp_vault / "findings" / "F-001.md").read_text()
    assert "## PoC" in written
    assert "full repro" in written


def test_write_note_rejection_records_frontmatter_incomplete_in_audit(tmp_vault: Path) -> None:
    """V0.5: rejected write_note must emit a tool.error audit event with the
    frontmatter_incomplete discriminator + the field-level errors + path."""
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)
    dispatch_tool(
        "write_note",
        {
            "path": "hosts/h.md",
            "kind": "host",
            "frontmatter": {"hostname": "h", "ip": "1.2.3.4"},
            "body": "",
        },
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    entries = list(audit.iter_entries())
    rejection = [e for e in entries if e.get("error") == "frontmatter_incomplete"]
    assert len(rejection) == 1
    assert rejection[0]["path"] == "hosts/h.md"
    assert rejection[0]["tool"] == "write_note"
    assert any("alive" in err for err in rejection[0]["errors"])


# --- vault_summary ----------------------------------------------------


def _seed_vault(tmp_vault: Path) -> None:
    """Drop a few realistic notes into the vault for summary/recall tests."""
    (tmp_vault / "hosts" / "172.20.0.1.md").write_text(
        "---\nhostname: juice-shop\nip: 172.20.0.1\nalive: true\n"
        "tech_stack: [Node.js, Express]\n---\nThe target.\n"
    )
    (tmp_vault / "hosts" / "172.20.0.2.md").write_text(
        "---\nhostname: db\nip: 172.20.0.2\nalive: false\ntech_stack: []\n---\n"
    )
    (tmp_vault / "services" / "172.20.0.1:3000.md").write_text(
        "---\nhost: 172.20.0.1\nport: 3000\nprotocol: tcp\n"
        "service: http\nbanner: 'Express 4.22'\n---\n"
    )
    (tmp_vault / "findings" / "F-001-sqli.md").write_text(
        "---\nid: F-001\ntitle: SQLi in /search\nhost: 172.20.0.1\n"
        "port: 3000\ncvss: 7.5\nstatus: confirmed\n"
        "evidence: \"curl /search?q=' OR 1=1\"\n---\n# F-001\nSQL injection.\n"
    )
    (tmp_vault / "findings" / "F-002-dirlist.md").write_text(
        "---\nid: F-002\ntitle: Directory listing /ftp\nhost: 172.20.0.1\n"
        "port: 3000\ncvss: 5.3\nstatus: candidate\n"
        "evidence: 'curl /ftp/ returns HTML listing'\n---\n# F-002\n"
    )


def test_vault_summary_returns_counts_and_top_findings(tmp_vault: Path) -> None:
    import json as _json

    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "vault_summary",
        {},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    assert is_error is False
    data = _json.loads(content)
    assert data["counts"]["host"] == 2
    assert data["counts"]["service"] == 1
    assert data["counts"]["finding"] == 2
    assert data["counts"]["credential"] == 0
    assert data["total_notes"] == 5
    titles = [f["title"] for f in data["top_findings"]]
    assert titles[0] == "SQLi in /search"
    assert titles[1] == "Directory listing /ftp"
    alive_states = {h["hostname"]: h["alive"] for h in data["hosts"]}
    assert alive_states["juice-shop"] is True
    assert alive_states["db"] is False


def test_vault_summary_empty_vault_yields_zero_counts(tmp_vault: Path) -> None:
    import json as _json

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, _ = dispatch_tool(
        "vault_summary",
        {},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    data = _json.loads(content)
    assert data["counts"]["host"] == 0
    assert data["top_findings"] == []
    assert data["hosts"] == []


def test_vault_summary_emits_audit_with_counts(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    dispatch_tool(
        "vault_summary",
        {},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    entries = list(audit.iter_entries())
    result = next(
        e for e in entries
        if e.get("event") == "tool.result"
        and e.get("name") == "vault_summary"
    )
    assert result["counts"]["host"] == 2


# --- recall -----------------------------------------------------------


def test_recall_finds_substring_with_snippet(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "recall",
        {"query": "SQLi"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    assert is_error is False
    assert "F-001-sqli.md" in content
    assert "SQLi in /search" in content


def test_recall_kind_filter_restricts_to_subdir(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content_any, _ = dispatch_tool(
        "recall", {"query": "172.20.0.1"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    content_finding, _ = dispatch_tool(
        "recall", {"query": "172.20.0.1", "kind": "finding"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    assert "hosts/" in content_any
    assert "findings/" in content_any
    assert "findings/" in content_finding
    assert "hosts/" not in content_finding


def test_recall_no_hits_returns_friendly_message(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "recall", {"query": "non-existent-keyword-xyz"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    assert is_error is False
    assert "no hits" in content.lower()


def test_recall_unknown_kind_yields_error(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "recall", {"query": "foo", "kind": "made-up-kind"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    assert is_error is True
    assert "made-up-kind" in content


def test_recall_case_insensitive(tmp_vault: Path) -> None:
    _seed_vault(tmp_vault)
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, _ = dispatch_tool(
        "recall", {"query": "SQLI"},  # uppercase
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    assert "F-001-sqli.md" in content


def test_vault_summary_and_recall_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "vault_summary" in names
    assert "recall" in names


# --- http -------------------------------------------------------------


def _curl_response(
    status_line: str,
    headers: dict[str, str],
    body: str,
    elapsed_seconds: float = 0.123,
) -> str:
    """Build a fake curl -i output with the timing sentinel appended."""
    header_lines = [status_line] + [f"{k}: {v}" for k, v in headers.items()]
    head = "\r\n".join(header_lines)
    return f"{head}\r\n\r\n{body}\n---BULWARK-TIMING---\n{elapsed_seconds}"


def _http_test_kwargs(tmp_vault: Path, sandbox: Any) -> dict[str, Any]:
    return {
        "vault": Vault(tmp_vault),
        "sandbox": sandbox,
        "scope_guard": ScopeGuard(
            Scope(domains=["acme.com"], ips=["172.18.0.2/32"], excluded=[])
        ),
        "audit": AuditLog(tmp_vault.parent / "audit.jsonl"),
    }


def test_http_get_parses_status_headers_and_body(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response(
            "HTTP/1.1 200 OK",
            {"Server": "Express", "Content-Type": "text/html"},
            "<html><title>Juice Shop</title></html>",
        ),
        stderr="",
        exit_code=0,
        truncated=False,
    )
    content, is_error = dispatch_tool(
        "http",
        {"url": "http://acme.com/"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is False
    data = _json.loads(content)
    assert data["status"] == 200
    assert data["headers"]["Server"] == "Express"
    assert "Juice Shop" in data["body_preview"]
    assert data["body_truncated"] is False
    assert data["elapsed_ms"] == 123  # 0.123s → 123ms


def test_http_default_method_is_get(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-X GET" in cmd


def test_http_post_with_body_passes_data_binary(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 201 Created", {}, "{}"),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {
            "method": "POST",
            "url": "http://acme.com/api/users",
            "body": '{"email":"a@b.c"}',
            "headers": {"Content-Type": "application/json"},
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-X POST" in cmd
    assert "--data-binary" in cmd
    assert "Content-Type: application/json" in cmd


def test_http_truncates_large_bodies(tmp_vault: Path) -> None:
    import json as _json

    big_body = "x" * 5000  # > 3000 cap
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, big_body),
        stderr="", exit_code=0, truncated=False,
    )
    content, _ = dispatch_tool(
        "http",
        {"url": "http://acme.com/big"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    data = _json.loads(content)
    assert len(data["body_preview"]) == 3000
    assert data["body_truncated"] is True
    assert data["body_total_bytes"] == 5000


def test_http_scope_violation_for_off_target_url(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "http",
        {"url": "http://1.1.1.1/exfil"},  # not in scope
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is True
    assert "SCOPE VIOLATION" in content
    sandbox.execute.assert_not_called()


def test_http_status_none_marks_is_error_true(tmp_vault: Path) -> None:
    """Connection failure: curl returns no headers, status=None. Tool
    surfaces is_error=True so the agent retries with a different URL."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="",  # curl couldn't connect, nothing to parse
        stderr="curl: (7) Failed to connect",
        exit_code=7,
        truncated=False,
    )
    content, is_error = dispatch_tool(
        "http",
        {"url": "http://acme.com/down"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is True
    import json as _json
    data = _json.loads(content)
    assert data["status"] is None
    assert data["exit_code"] == 7


def test_http_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "http" in names


# --- recon ------------------------------------------------------------


def _recon_kwargs(tmp_vault: Path, sandbox: Any, profile: str = "loud") -> dict[str, Any]:
    return {
        "vault": Vault(tmp_vault),
        "sandbox": sandbox,
        "scope_guard": ScopeGuard(
            Scope(domains=["acme.com"], ips=["172.18.0.2/32"], excluded=[]),
            stealth_profile=profile,
        ),
        "audit": AuditLog(tmp_vault.parent / "audit.jsonl"),
    }


def test_recon_port_scan_loud_uses_t4(tmp_vault: Path) -> None:
    """Loud profile bumps nmap to -T4. Verify the wrapper picks the right
    flags by inspecting the command sent to the sandbox."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="80/tcp open http", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "recon",
        {"intent": "port_scan", "target": "172.18.0.2"},
        **_recon_kwargs(tmp_vault, sandbox, profile="loud"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "nmap" in cmd
    assert "-T4" in cmd
    assert "172.18.0.2" in cmd


def test_recon_port_scan_paranoid_uses_t0(tmp_vault: Path) -> None:
    """Paranoid profile uses -T0 (slowest)."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "recon",
        {"intent": "port_scan", "target": "172.18.0.2"},
        **_recon_kwargs(tmp_vault, sandbox, profile="paranoid"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-T0" in cmd


def test_recon_subdomain_enum_paranoid_passive_only(tmp_vault: Path) -> None:
    """Paranoid: subfinder restricted to passive sources, no -all -recursive."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "recon",
        {"intent": "subdomain_enum", "target": "acme.com"},
        **_recon_kwargs(tmp_vault, sandbox, profile="paranoid"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-sources" in cmd  # passive sources flag
    assert "-recursive" not in cmd
    assert "-all" not in cmd


def test_recon_subdomain_enum_loud_uses_active_brute(tmp_vault: Path) -> None:
    """Loud: subfinder with -all -recursive (active brute force)."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "recon",
        {"intent": "subdomain_enum", "target": "acme.com"},
        **_recon_kwargs(tmp_vault, sandbox, profile="loud"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-all" in cmd
    assert "-recursive" in cmd


def test_recon_off_target_blocked_by_scope_guard(tmp_vault: Path) -> None:
    """Even with the wrapper, ScopeGuard validates the resolved command."""
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "recon",
        {"intent": "port_scan", "target": "1.1.1.1"},  # not in scope
        **_recon_kwargs(tmp_vault, sandbox, profile="loud"),
    )
    assert is_error is True
    assert "SCOPE VIOLATION" in content
    sandbox.execute.assert_not_called()


def test_recon_unknown_intent_yields_error(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "recon",
        {"intent": "made-up", "target": "172.18.0.2"},
        **_recon_kwargs(tmp_vault, sandbox, profile="loud"),
    )
    assert is_error is True
    assert "made-up" in content


def test_recon_audit_records_intent_and_profile(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="ok", stderr="", exit_code=0, truncated=False,
    )
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    dispatch_tool(
        "recon",
        {"intent": "http_probe", "target": "172.18.0.2"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=ScopeGuard(
            Scope(domains=[], ips=["172.18.0.2/32"], excluded=[]),
            stealth_profile="normal",
        ),
        audit=audit,
    )
    entries = list(audit.iter_entries())
    result = next(
        e for e in entries
        if e.get("event") == "tool.result" and e.get("name") == "recon"
    )
    assert result["intent"] == "http_probe"
    assert result["profile"] == "normal"


def test_recon_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "recon" in names


# --- execute output truncation ----------------------------------------


def test_execute_output_under_cap_unchanged(tmp_vault: Path) -> None:
    """Small outputs pass through verbatim — no marker added."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="line1\nline2\nline3",
        stderr="", exit_code=0, truncated=False,
    )
    content, _ = dispatch_tool(
        "execute",
        {"cmd": "echo test"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        audit=AuditLog(tmp_vault.parent / "audit.jsonl"),
    )
    assert "line1\nline2\nline3" in content
    assert "truncated" in content  # exit_code line uses the word too
    assert "bytes truncated" not in content  # but the marker isn't there


def test_login_writes_cookie_jar_to_sandbox(tmp_vault: Path) -> None:
    """The `login` tool calls curl with --cookie-jar so Set-Cookie
    response headers persist for subsequent http(use_session=true) calls."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response(
            "HTTP/1.1 200 OK",
            {"Set-Cookie": "session=abc123; Path=/"},
            '{"authentication":{"token":"eyJ..."}}',
        ),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "login",
        {"url": "http://acme.com/rest/user/login",
         "body": '{"email":"a@b.c","password":"x"}',
         "headers": {"Content-Type": "application/json"}},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--cookie-jar" in cmd
    assert "/tmp/hellhound-session.cookies" in cmd
    # Default method is POST (the schema enum allows GET too)
    assert "-X POST" in cmd


def test_login_post_body_passed_via_data_binary(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "login",
        {"url": "http://acme.com/login",
         "body": '{"email":"a@b.c","password":"hunter2"}',
         "headers": {"Content-Type": "application/json"}},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--data-binary" in cmd


def test_http_use_session_true_adds_cookie_flag(tmp_vault: Path) -> None:
    """http(url, use_session=True) sends --cookie pointing at the jar.

    v3.4 update: use_session=True now ALSO writes --cookie-jar so the
    jar tracks server-side cookie rotation across the session. See
    test_http_use_session_also_writes_jar for the explicit assertion."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/me", "use_session": True},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--cookie /tmp/hellhound-session.cookies" in cmd


def test_http_use_session_false_omits_cookie_flag(tmp_vault: Path) -> None:
    """Default behaviour: no session, no --cookie flag."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/public"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--cookie" not in cmd


def test_logout_removes_session_jar(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    _content, is_error = dispatch_tool(
        "logout",
        {},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is False
    cmd = sandbox.execute.call_args[0][0]
    assert "rm -f" in cmd
    assert "/tmp/hellhound-session.cookies" in cmd


def test_auth_state_compare_makes_two_requests_and_diffs(tmp_vault: Path) -> None:
    """Both calls to sandbox.execute happen — one with --cookie, one without.
    The diff is exposed structurally so the LLM can reason about it."""
    import json as _json

    sandbox = MagicMock()
    # First call: with session (auth) → 200 + 1024 bytes
    # Second call: without session (unauth) → 401 + 0 bytes
    sandbox.execute.side_effect = [
        ExecResult(
            stdout=_curl_response("HTTP/1.1 200 OK", {}, "x" * 1024),
            stderr="", exit_code=0, truncated=False,
        ),
        ExecResult(
            stdout=_curl_response("HTTP/1.1 401 Unauthorized", {}, ""),
            stderr="", exit_code=0, truncated=False,
        ),
    ]
    content, is_error = dispatch_tool(
        "auth_state_compare",
        {"url": "http://acme.com/api/users/42"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is False
    data = _json.loads(content)
    assert data["auth"]["status"] == 200
    assert data["unauth"]["status"] == 401
    assert data["differs_status"] is True
    assert data["verdict"] == "protected: unauth correctly rejected"
    # Two HTTP calls were made
    assert sandbox.execute.call_count == 2


def test_auth_state_compare_detects_leak_when_unauth_returns_2xx(tmp_vault: Path) -> None:
    """The IDOR-detection signal: unauth gets a 200 with similar content."""
    import json as _json

    sandbox = MagicMock()
    body = "user data here" * 50
    sandbox.execute.side_effect = [
        ExecResult(
            stdout=_curl_response("HTTP/1.1 200 OK", {}, body),
            stderr="", exit_code=0, truncated=False,
        ),
        ExecResult(
            stdout=_curl_response("HTTP/1.1 200 OK", {}, body),
            stderr="", exit_code=0, truncated=False,
        ),
    ]
    content, _ = dispatch_tool(
        "auth_state_compare",
        {"url": "http://acme.com/api/users/42"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    data = _json.loads(content)
    assert "leaks" in data["verdict"]
    assert data["differs_status"] is False


def test_session_tools_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "login" in names
    assert "logout" in names
    assert "auth_state_compare" in names
    # And http now has use_session in its schema
    http_schema = next(t for t in TOOL_SCHEMAS if t.name == "http")
    assert "use_session" in http_schema.input_schema["properties"]


# --- sqlmap_run ----------------------------------------------------------


_SQLMAP_VULNERABLE_SAMPLE = """
[INFO] testing connection to the target URL
[INFO] checking if the target is protected by some kind of WAF/IPS
[INFO] testing if the target URL content is stable
[INFO] testing if GET parameter 'q' is dynamic
[INFO] heuristic (basic) test shows that GET parameter 'q' might be injectable
[INFO] testing for SQL injection on GET parameter 'q'
sqlmap identified the following injection point(s) with a total of 47 HTTP(s) requests:
---
Parameter: q (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: q=test' AND 1=1-- -

    Type: error-based
    Title: SQLite error
    Payload: q=test' AND 5193=CAST((CHR(113)||CHR(118)||CHR(118)||CHR(98)||CHR(113))||(SELECT (CASE WHEN (5193=5193) THEN 1 ELSE 0 END))::text||(CHR(113)||CHR(112)||CHR(122)||CHR(120)||CHR(113)) AS NUMERIC)-- -
---
[INFO] the back-end DBMS is SQLite
back-end DBMS: SQLite
"""

_SQLMAP_NOT_VULNERABLE_SAMPLE = """
[INFO] testing connection to the target URL
[INFO] testing if GET parameter 'q' is dynamic
[INFO] GET parameter 'q' does not seem to be injectable
[CRITICAL] all tested parameters do not appear to be injectable
"""


def test_sqlmap_run_parses_vulnerable_output(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_SQLMAP_VULNERABLE_SAMPLE, stderr="", exit_code=0, truncated=False,
    )
    content, is_error = dispatch_tool(
        "sqlmap_run",
        {"url": "http://acme.com/search?q=test"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is False
    data = _json.loads(content)
    assert data["vulnerable"] is True
    assert data["parameter"] == "q (GET)"
    assert data["technique"] == "boolean-based blind"
    assert "AND 1=1" in data["payload"]
    assert data["db_type"] == "SQLite"


def test_sqlmap_run_parses_not_vulnerable_output(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_SQLMAP_NOT_VULNERABLE_SAMPLE, stderr="", exit_code=0, truncated=False,
    )
    content, _ = dispatch_tool(
        "sqlmap_run",
        {"url": "http://acme.com/search?q=test"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    data = _json.loads(content)
    assert data["vulnerable"] is False
    assert data["parameter"] is None


def test_sqlmap_run_uses_batch_and_random_agent(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "sqlmap_run",
        {"url": "http://acme.com/x", "level": 3, "risk": 2},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--batch" in cmd
    assert "--random-agent" in cmd
    assert "--level=3" in cmd
    assert "--risk=2" in cmd


def test_sqlmap_run_post_with_data_and_cookie(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "sqlmap_run",
        {
            "url": "http://acme.com/login",
            "data": "user=admin&pass=test",
            "cookie": "session=abc",
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--data" in cmd
    assert "--cookie" in cmd
    assert "session=abc" in cmd


# --- dir_brute -----------------------------------------------------------


_FFUF_HITS_SAMPLE = """\
{
  "results": [
    {"input": {"FUZZ": "admin"}, "url": "http://acme.com/admin", "status": 401, "length": 156},
    {"input": {"FUZZ": ".git"}, "url": "http://acme.com/.git", "status": 200, "length": 23},
    {"input": {"FUZZ": "robots.txt"}, "url": "http://acme.com/robots.txt", "status": 200, "length": 80}
  ]
}
"""


def test_dir_brute_parses_ffuf_hits(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_FFUF_HITS_SAMPLE, stderr="", exit_code=0, truncated=False,
    )
    content, _ = dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    data = _json.loads(content)
    assert len(data["hits"]) == 3
    paths = [h["path"] for h in data["hits"]]
    assert "admin" in paths
    assert ".git" in paths
    assert data["hits"][1]["status"] == 200


def test_dir_brute_uses_ffuf_with_fuzz_marker(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "ffuf" in cmd
    assert "FUZZ" in cmd
    # Status filter is set to surface 200/30x/40x
    assert "200,301,302,401,403" in cmd


def test_dir_brute_extensions_appended(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com", "extensions": ["php", "bak"]},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-e" in cmd
    assert ".php,.bak" in cmd


def test_dir_brute_threads_clamped_to_50(tmp_vault: Path) -> None:
    """An LLM passing threads=1000 still gets a sane bound."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com", "threads": 1000},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-t 50" in cmd  # clamped


# --- hydra_brute ---------------------------------------------------------


_HYDRA_SUCCESS_SAMPLE = """
Hydra v9.5 (c) 2023 by van Hauser/THC.
Hydra (https://github.com/vanhauser-thc/thc-hydra) starting at 2026-05-06 14:50:00
[DATA] max 1 task per 1 server, overall 1 task, 5 login tries (l:1/p:5), ~5 tries per task
[DATA] attacking ssh://172.18.0.2:22/
[22][ssh] host: 172.18.0.2   login: admin   password: hunter2
1 of 1 target successfully completed, 1 valid password found
"""

_HYDRA_NO_CREDS_SAMPLE = """
Hydra v9.5 (c) 2023 by van Hauser/THC.
[DATA] max 1 task per 1 server, overall 1 task, 5 login tries
[DATA] attacking ssh://172.18.0.2:22/
1 of 1 target completed, 0 valid passwords found
"""


def test_hydra_brute_parses_credentials_found(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_HYDRA_SUCCESS_SAMPLE, stderr="", exit_code=0, truncated=False,
    )
    content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "admin",
            "passlist": "/tmp/passes.txt",
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is False
    data = _json.loads(content)
    creds = data["credentials_found"]
    assert len(creds) == 1
    assert creds[0]["user"] == "admin"
    assert creds[0]["pass"] == "hunter2"
    assert creds[0]["service"] == "ssh"


def test_hydra_brute_no_creds_returns_empty_list(tmp_vault: Path) -> None:
    import json as _json

    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_HYDRA_NO_CREDS_SAMPLE, stderr="", exit_code=1, truncated=False,
    )
    content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "admin",
            "passlist": "wrong",
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    # Hydra exit code 1 means "no creds"; not an error from our pov.
    assert is_error is False
    data = _json.loads(content)
    assert data["credentials_found"] == []


def test_hydra_brute_anti_lockout_single_thread_and_first(tmp_vault: Path) -> None:
    """Anti-lockout: -t 1 (single thread) + -f (stop at first success)."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "admin",
            "passlist": "test",
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-t 1" in cmd
    assert "-f" in cmd
    # And wrapped in `timeout` for the absolute attempt cap
    assert cmd.startswith("timeout ")


def test_hydra_brute_max_attempts_above_hard_cap_rejected(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "u",
            "passlist": "p",
            "max_attempts": 100,
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    assert is_error is True
    assert "hard cap" in content.lower()
    sandbox.execute.assert_not_called()


def test_hydra_brute_http_post_form_uses_form_path(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "hydra_brute",
        {
            "target": "acme.com",
            "service": "http-post-form",
            "userlist": "admin",
            "passlist": "test",
            "form_path": "/login:user=^USER^&pass=^PASS^:F=invalid",
        },
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "http-post-form" in cmd
    assert "user=^USER^" in cmd


def test_sprint4_tools_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "sqlmap_run" in names
    assert "dir_brute" in names
    assert "hydra_brute" in names


# --- run_playbook ----------------------------------------------------


def test_run_playbook_returns_markdown_with_target_substituted(tmp_vault: Path) -> None:
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "run_playbook",
        {"name": "low_hanging_files", "target": "http://acme.com"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    assert is_error is False
    assert "# Playbook: low_hanging_files" in content
    assert "http://acme.com" in content
    assert "{target}" not in content
    assert "robots.txt" in content


def test_run_playbook_unknown_name_returns_error(tmp_vault: Path) -> None:
    content, is_error = dispatch_tool(
        "run_playbook",
        {"name": "made-up", "target": "x"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=AuditLog(tmp_vault.parent / "audit.jsonl"),
    )
    assert is_error is True
    assert "made-up" in content


def test_run_playbook_audit_records_step_count(tmp_vault: Path) -> None:
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    dispatch_tool(
        "run_playbook",
        {"name": "web_app_unauth", "target": "acme.com"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    entries = list(audit.iter_entries())
    result = next(e for e in entries
                  if e.get("event") == "tool.result"
                  and e.get("name") == "run_playbook")
    assert result["playbook"] == "web_app_unauth"
    assert result["step_count"] >= 4


def test_run_playbook_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "run_playbook" in names


# --- cve_lookup --------------------------------------------------------


def test_cve_lookup_returns_matches_for_known_component(tmp_vault: Path) -> None:
    import json as _json

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "cve_lookup",
        {"component": "express", "version": "4.17.1"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    assert is_error is False
    data = _json.loads(content)
    assert data["component"] == "express"
    assert data["component_known"] is True
    assert len(data["matches"]) >= 1
    # First match has the expected shape
    first = data["matches"][0]
    assert first["cve_id"].startswith("CVE-")
    assert first["severity"] in ("critical", "high", "moderate", "low")
    assert first["summary"]
    assert first["poc_pointer"]


def test_cve_lookup_unknown_component_includes_hint(tmp_vault: Path) -> None:
    import json as _json

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, _ = dispatch_tool(
        "cve_lookup",
        {"component": "no-such-thing", "version": "1.0"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=None,
        audit=audit,
    )
    data = _json.loads(content)
    assert data["component_known"] is False
    assert data["matches"] == []
    # The hint lists the known components so the agent can pick one
    assert "hint" in data
    assert "express" in data["hint"]


def test_cve_lookup_audit_records_match_count(tmp_vault: Path) -> None:
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    dispatch_tool(
        "cve_lookup",
        {"component": "apache", "version": "2.4.49"},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
    )
    entries = list(audit.iter_entries())
    result = next(
        e for e in entries
        if e.get("event") == "tool.result" and e.get("name") == "cve_lookup"
    )
    assert result["component"] == "apache"
    assert result["match_count"] >= 1
    assert result["component_known"] is True


def test_cve_lookup_alias_resolves(tmp_vault: Path) -> None:
    """Agent might fingerprint 'apache' or 'httpd' — both must work."""
    import json as _json

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    for alias in ("apache", "httpd", "Apache-Httpd"):
        content, _ = dispatch_tool(
            "cve_lookup",
            {"component": alias, "version": "2.4.49"},
            vault=Vault(tmp_vault), sandbox=None, scope_guard=None, audit=audit,
        )
        data = _json.loads(content)
        assert data["component_known"] is True
        assert data["component"] == "apache-httpd"


def test_cve_lookup_in_tool_schemas() -> None:
    names = {t.name for t in TOOL_SCHEMAS}
    assert "cve_lookup" in names


# --- v3.4: http(follow_redirects) + jar persistence ---------------------


def test_http_follow_redirects_adds_location_flag(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/", "follow_redirects": True},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--location" in cmd


def test_http_default_does_not_follow_redirects(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/"},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--location" not in cmd


def test_http_use_session_also_writes_jar(tmp_vault: Path) -> None:
    """v3.4 change: use_session=True now ALSO writes the jar so cookies
    rotated mid-session aren't lost."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=_curl_response("HTTP/1.1 200 OK", {"Set-Cookie": "s=xyz"}, ""),
        stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "http",
        {"url": "http://acme.com/account", "use_session": True},
        **_http_test_kwargs(tmp_vault, sandbox),
    )
    cmd = sandbox.execute.call_args[0][0]
    # Both flags now present
    assert "--cookie /tmp/hellhound-session.cookies" in cmd
    assert "--cookie-jar /tmp/hellhound-session.cookies" in cmd


# --- v3.4: profile-aware caps -----------------------------------------


def _stealth_kwargs(tmp_vault: Path, sandbox: Any, profile: str) -> dict[str, Any]:
    return {
        "vault": Vault(tmp_vault),
        "sandbox": sandbox,
        "scope_guard": ScopeGuard(
            Scope(domains=["acme.com"], ips=["172.18.0.2/32"], excluded=[]),
            stealth_profile=profile,
        ),
        "audit": AuditLog(tmp_vault.parent / "audit.jsonl"),
    }


def test_dir_brute_paranoid_caps_threads_to_1(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com", "threads": 50},
        **_stealth_kwargs(tmp_vault, sandbox, "paranoid"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-t 1" in cmd


def test_dir_brute_stealth_caps_threads_to_2(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com", "threads": 50},
        **_stealth_kwargs(tmp_vault, sandbox, "stealth"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-t 2" in cmd


def test_dir_brute_loud_keeps_operator_threads(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "dir_brute",
        {"target": "http://acme.com", "threads": 30},
        **_stealth_kwargs(tmp_vault, sandbox, "loud"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "-t 30" in cmd


def test_sqlmap_run_paranoid_floors_level_and_risk(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "sqlmap_run",
        {"url": "http://acme.com/x", "level": 5, "risk": 3},
        **_stealth_kwargs(tmp_vault, sandbox, "paranoid"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--level=1" in cmd
    assert "--risk=1" in cmd


def test_sqlmap_run_normal_keeps_operator_level(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    dispatch_tool(
        "sqlmap_run",
        {"url": "http://acme.com/x", "level": 3, "risk": 2},
        **_stealth_kwargs(tmp_vault, sandbox, "normal"),
    )
    cmd = sandbox.execute.call_args[0][0]
    assert "--level=3" in cmd
    assert "--risk=2" in cmd


def test_hydra_brute_paranoid_caps_max_attempts(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "u",
            "passlist": "p",
            "max_attempts": 20,  # under the 50 hard cap, but over the 5 profile cap
        },
        **_stealth_kwargs(tmp_vault, sandbox, "paranoid"),
    )
    assert is_error is True
    assert "paranoid profile cap" in content.lower()
    sandbox.execute.assert_not_called()


def test_hydra_brute_stealth_also_caps_at_5(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "u",
            "passlist": "p",
            "max_attempts": 10,
        },
        **_stealth_kwargs(tmp_vault, sandbox, "stealth"),
    )
    assert is_error is True
    assert "stealth profile cap" in content.lower()


def test_hydra_brute_loud_keeps_operator_max(tmp_vault: Path) -> None:
    """Loud profile leaves the original 50 hard cap as the only ceiling."""
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    _content, is_error = dispatch_tool(
        "hydra_brute",
        {
            "target": "172.18.0.2",
            "service": "ssh",
            "userlist": "u",
            "passlist": "p",
            "max_attempts": 25,
        },
        **_stealth_kwargs(tmp_vault, sandbox, "loud"),
    )
    assert is_error is False  # within hard cap, allowed
    sandbox.execute.assert_called_once()


def test_execute_output_over_cap_truncates_middle(tmp_vault: Path) -> None:
    """30K-char output gets head+tail with middle dropped."""
    big = "A" * 3000 + "B" * 24000 + "C" * 3000  # 30K total
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout=big, stderr="", exit_code=0, truncated=False,
    )
    content, _ = dispatch_tool(
        "execute",
        {"cmd": "nmap -A 1.2.3.4"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        audit=AuditLog(tmp_vault.parent / "audit.jsonl"),
    )
    # Head + tail kept; middle B's dropped
    assert "A" * 3000 in content
    assert "C" * 3000 in content
    # The big middle chunk is gone
    assert "B" * 5000 not in content
    # Marker tells the LLM how many bytes were dropped
    assert "bytes truncated" in content


# --- JWT dispatch tests ---------------------------------------------------


def test_dispatch_jwt_inspect_returns_decoded_token(tmp_vault: Path) -> None:
    import json as _json

    import jwt as pyjwt

    token = pyjwt.encode({"sub": "alice", "role": "user"}, "secret", algorithm="HS256")
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "jwt_inspect",
        {"token": token},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    assert is_error is False
    payload = _json.loads(content)
    assert payload["header"]["alg"] == "HS256"
    assert payload["payload"]["sub"] == "alice"


def test_dispatch_jwt_forge_none_alg(tmp_vault: Path) -> None:
    import json as _json

    import jwt as pyjwt

    token = pyjwt.encode({"sub": "x"}, "secret", algorithm="HS256")
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "jwt_forge",
        {"token": token, "alg": "none", "payload_patches": {"role": "admin"}},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    assert is_error is False
    forged = _json.loads(content)["forged_token"]
    parts = forged.split(".")
    assert parts[2] == ""  # alg=none → empty signature


def test_dispatch_jwt_forge_invalid_alg_returns_error(tmp_vault: Path) -> None:
    import jwt as pyjwt

    token = pyjwt.encode({"sub": "x"}, "secret", algorithm="HS256")
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "jwt_forge",
        {"token": token, "alg": "ROT13"},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    assert is_error is True
    assert "unsupported alg" in content.lower()


# --- crack_hash dispatch tests -------------------------------------------


def test_dispatch_crack_hash_finds_md5(tmp_vault: Path, tmp_path: Path) -> None:
    wl = tmp_path / "wl.txt"
    wl.write_text("foo\npassword\nbar\n")
    target = hashlib.md5(b"password").hexdigest()
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "crack_hash",
        {"hash_value": target, "hash_type": "md5", "wordlist": str(wl)},
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert payload["cracked"] is True
    assert payload["plaintext"] == "password"


def test_dispatch_crack_hash_default_wordlist_missing_returns_error(tmp_vault: Path) -> None:
    """When wordlist omitted, default sandbox path is used. In tests, that path
    doesn't exist on the host filesystem — should be a clean structured error."""
    target = hashlib.md5(b"password").hexdigest()
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "crack_hash",
        {"hash_value": target, "hash_type": "md5"},  # no wordlist
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    # Either is_error=True (FileNotFoundError) OR cracked=False with error str
    if is_error:
        assert "wordlist not found" in content.lower() or "no such file" in content.lower()
    else:
        import json as _json
        payload = _json.loads(content)
        assert payload["cracked"] is False


# --- upload_file dispatch tests ------------------------------------------


def test_dispatch_upload_file_via_mock_transport(tmp_vault: Path) -> None:
    """upload_file dispatches to upload_file_lib with the right kwargs.

    Since the upload module uses _client injection for testing, we exercise
    the full path with a real (in-process) MockTransport and verify the
    response is properly serialized back to the LLM.
    """
    # Use 127.0.0.1:1 — port 1 is always connection-refused on both Linux
    # and Windows, so httpx will raise a ConnectError (subclass of HTTPError).
    # Scope must allow 127.0.0.1 so we can verify the scope-guard pass-through.
    target = "http://127.0.0.1:1/upload"
    scope = ScopeGuard(Scope(domains=[], ips=["127.0.0.1/32"], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    # The upload will fail with a connection-refused error (port 1), but
    # we verify it gets PAST the scope check and into the http layer.
    content_str, is_error = dispatch_tool(
        "upload_file",
        {
            "url": target,
            "content": "x",
            "filename": "x.txt",
            "mime_strategy": "match",
        },
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    # Expected: connection-level error (httpx.HTTPError) → "upload failed: ..."
    # NOT a scope violation.
    assert is_error is True
    assert "scope violation" not in content_str.lower()


def test_dispatch_upload_file_scope_guard_rejects_out_of_scope_url(tmp_vault: Path) -> None:
    """upload_file must route through ScopeGuard like http() does."""
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "upload_file",
        {
            "url": "http://out-of-scope.example.com/upload",
            "content": "x",
            "filename": "x.txt",
            "mime_strategy": "match",
        },
        vault=Vault(tmp_vault),
        sandbox=None,
        scope_guard=scope,
        audit=audit,
    )
    assert is_error is True
    assert "scope violation" in content.lower()


# ----- Profile-gate helpers -----


def test_profile_rank_ordering() -> None:
    """Profile rank: loud(3) > normal(2) > stealth(1) > paranoid(0). Larger = more permissive."""
    assert _profile_rank("loud") == 3
    assert _profile_rank("normal") == 2
    assert _profile_rank("stealth") == 1
    assert _profile_rank("paranoid") == 0


def test_profile_rank_unknown_raises() -> None:
    with pytest.raises(ValueError, match="unknown stealth profile"):
        _profile_rank("aggressive")


def test_requires_profile_min_blocks_when_too_restrictive() -> None:
    """A tool gated at min='normal' is BLOCKED in stealth and paranoid."""
    assert _requires_profile_min("normal", "stealth") is False
    assert _requires_profile_min("normal", "paranoid") is False


def test_requires_profile_min_allows_when_permissive_enough() -> None:
    assert _requires_profile_min("normal", "normal") is True
    assert _requires_profile_min("normal", "loud") is True
    assert _requires_profile_min("loud", "loud") is True


def test_requires_profile_min_loud_only_tools() -> None:
    """A tool gated at min='loud' is BLOCKED in everything except loud."""
    assert _requires_profile_min("loud", "loud") is True
    assert _requires_profile_min("loud", "normal") is False
    assert _requires_profile_min("loud", "stealth") is False
    assert _requires_profile_min("loud", "paranoid") is False


# --- target_shell dispatch tests -----------------------------------------


def test_dispatch_target_shell_spawn_returns_session_id(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """target_shell(action=spawn) returns a fresh session_id and registers it."""
    sandbox = MagicMock()
    sandbox._sessions = {}
    fake_session = MagicMock()
    fake_session.session_id = "s-abc123"
    fake_session.cwd = "/"

    def fake_spawn(*, cmd: str, session_id: str, **_kw: Any) -> Any:
        sandbox._sessions[session_id] = fake_session
        return fake_session

    monkeypatch.setattr("hellhound.postex.shell_session.ShellSession.spawn", fake_spawn)

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "spawn", "spawn_via": "exec", "cmd": "bash"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert payload["session_id"] in sandbox._sessions


def test_dispatch_target_shell_run_uses_existing_session(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    fake_session = MagicMock()
    fake_session.run.return_value = "uid=1000(www-data)"
    fake_session.cwd = "/var/www"
    sandbox._sessions = {"s1": fake_session}

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "run", "session_id": "s1", "cmd": "id"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    fake_session.run.assert_called_once_with("id", timeout=30)
    import json as _json
    payload = _json.loads(content)
    assert "uid=1000" in payload["output"]
    assert payload["cwd"] == "/var/www"


def test_dispatch_target_shell_unknown_session_returns_error(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox._sessions = {}
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "run", "session_id": "ghost", "cmd": "id"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "unknown session" in content.lower()


def test_dispatch_target_shell_list_returns_active_sessions(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sess1 = MagicMock()
    sess1.session_id = "s1"
    sess1.cwd = "/"
    sess1.spawn_cmd = "bash"
    sandbox._sessions = {"s1": sess1}
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "list"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert any(s["session_id"] == "s1" for s in payload["sessions"])


# --- target_shell handoff: spawn_via=<listener_id> attaches to a captured shell ---
# Without this routing the agent has the listener AND the shell-session abstraction
# but no way to wire them together — observed across all v3.6 runs as
# "8 reverse_listener calls, 0 target_shell sessions".


def test_dispatch_target_shell_spawn_via_listener_id_attaches_relay_session(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When spawn_via matches a registered listener_id, dispatch must create
    a RelayShellSession bound to that listener (NOT a fresh pexpect spawn)."""
    sandbox = MagicMock()
    sandbox._sessions = {}
    fake_listener = MagicMock()
    fake_listener.listener_id = "L-cafe"
    fake_listener.poll.return_value = ""
    sandbox._listeners = {"L-cafe": fake_listener}

    captured: dict[str, Any] = {}

    def fake_attach(*, listener: Any, **_kw: Any) -> Any:
        captured["listener"] = listener
        sess = MagicMock()
        sess.session_id = listener.listener_id
        sess.cwd = "/"
        sess.spawn_cmd = f"<reverse-shell on listener {listener.listener_id}>"
        sandbox._sessions[sess.session_id] = sess
        return sess

    monkeypatch.setattr(
        "hellhound.postex.shell_session.RelayShellSession.attach", fake_attach
    )
    # Make sure pexpect.spawn is NOT called when routing to a listener.
    pexpect_calls: list[tuple[Any, ...]] = []

    def fake_pexpect_spawn(*a: Any, **kw: Any) -> Any:
        pexpect_calls.append((a, kw))
        raise AssertionError("ShellSession.spawn must not be called for listener handoff")

    monkeypatch.setattr(
        "hellhound.postex.shell_session.ShellSession.spawn", fake_pexpect_spawn
    )

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "spawn", "spawn_via": "L-cafe"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json

    payload = _json.loads(content)
    # The session is registered under the listener's id (so subsequent
    # target_shell(action='run', session_id='L-cafe', ...) Just Works).
    assert payload["session_id"] == "L-cafe"
    assert "L-cafe" in sandbox._sessions
    assert captured["listener"] is fake_listener
    assert pexpect_calls == []  # never fell through to pexpect


def test_dispatch_target_shell_run_routes_to_relay_session(
    tmp_vault: Path,
) -> None:
    """target_shell(action=run) on a relay-backed session calls its run()
    transparently — same dispatch path as a pexpect-backed session."""
    sandbox = MagicMock()
    relay_session = MagicMock()
    relay_session.run.return_value = "uid=0(root) gid=0(root)"
    relay_session.cwd = "/root"
    sandbox._sessions = {"L-cafe": relay_session}
    sandbox._listeners = {}

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "target_shell",
        {"action": "run", "session_id": "L-cafe", "cmd": "id"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    relay_session.run.assert_called_once_with("id", timeout=30)
    import json as _json

    payload = _json.loads(content)
    assert "uid=0(root)" in payload["output"]


def test_dispatch_target_shell_spawn_via_unknown_listener_uses_pexpect(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """spawn_via that does NOT match a registered listener (e.g. 'ssh user@host')
    must fall through to ShellSession.spawn — preserves ssh / docker exec usage."""
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}  # No listeners registered.

    fake_session = MagicMock()
    fake_session.session_id = "s-newbash"
    fake_session.cwd = "/"

    spawn_calls: list[dict[str, Any]] = []

    def fake_spawn(*, cmd: str, session_id: str, **_kw: Any) -> Any:
        spawn_calls.append({"cmd": cmd, "session_id": session_id})
        sandbox._sessions[session_id] = fake_session
        return fake_session

    monkeypatch.setattr("hellhound.postex.shell_session.ShellSession.spawn", fake_spawn)

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    _content, is_error = dispatch_tool(
        "target_shell",
        # Looks like "ssh user@host" — not a registered listener, so falls
        # through to pexpect-spawn of the cmd.
        {"action": "spawn", "spawn_via": "ssh nobody@1.2.3.4 -i /tmp/k"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is False
    assert len(spawn_calls) == 1


# --- reverse_listener dispatch tests -------------------------------------


def test_dispatch_reverse_listener_start_returns_id_and_port(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    sandbox = MagicMock()
    sandbox._listeners = {}
    fake_lst = MagicMock()
    fake_lst.listener_id = "L-abc"
    fake_lst.port = 4444

    def fake_start(*, sandbox: Any, listener_id: str, port: int | None = None) -> Any:
        sandbox._listeners[listener_id] = fake_lst
        return fake_lst

    monkeypatch.setattr("hellhound.postex.reverse_listener.ReverseListener.start", fake_start)

    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "reverse_listener",
        {"action": "start"},
        vault=Vault(tmp_vault), sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert payload["port"] == 4444


def test_dispatch_reverse_listener_blocked_in_stealth(tmp_vault: Path) -> None:
    """The whole tool refuses in stealth+paranoid (binds a port = noisy by definition)."""
    sandbox = MagicMock()
    sandbox._listeners = {}
    scope = ScopeGuard(
        Scope(domains=["acme.com"], ips=[], excluded=[]),
        stealth_profile="stealth",
    )
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "reverse_listener",
        {"action": "start"},
        vault=Vault(tmp_vault), sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "tool_blocked_by_profile" in content
    assert "reverse_listener" in content


def test_dispatch_reverse_listener_poll_returns_output(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    fake_lst = MagicMock()
    fake_lst.poll.return_value = "$ uid=33\n"
    sandbox._listeners = {"L1": fake_lst}
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "reverse_listener",
        {"action": "poll", "listener_id": "L1"},
        vault=Vault(tmp_vault), sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert "uid=33" in payload["output"]


def test_dispatch_payload_gen_returns_payload(tmp_vault: Path) -> None:
    scope = ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "payload_gen",
        {"kind": "reverse_shell", "shell": "bash", "lhost": "10.0.0.1", "lport": 4444},
        vault=Vault(tmp_vault), sandbox=None, scope_guard=scope, audit=audit,
    )
    assert is_error is False
    import json as _json
    payload = _json.loads(content)
    assert "/dev/tcp/10.0.0.1/4444" in payload["payload"]


def test_dispatch_pivot_blocked_in_stealth(tmp_vault: Path) -> None:
    sandbox = MagicMock()
    sandbox._sessions = {"sess1": MagicMock()}
    scope = ScopeGuard(
        Scope(domains=[], ips=["10.0.0.0/16"], excluded=[]),
        stealth_profile="stealth",
    )
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "pivot",
        {"action": "start", "via_session": "sess1", "target_cidr": "10.0.0.0/24", "mode": "ssh-dynamic"},
        vault=Vault(tmp_vault), sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "tool_blocked_by_profile" in content


def test_dispatch_pivot_refuses_out_of_scope_cidr(tmp_vault: Path) -> None:
    """Even in loud profile, pivot must refuse a target_cidr outside scope.ips."""
    sandbox = MagicMock()
    sandbox._sessions = {"sess1": MagicMock()}
    scope = ScopeGuard(
        Scope(domains=[], ips=["10.0.0.0/16"], excluded=[]),
        stealth_profile="loud",
    )
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    content, is_error = dispatch_tool(
        "pivot",
        {"action": "start", "via_session": "sess1", "target_cidr": "192.168.0.0/24", "mode": "ssh-dynamic"},
        vault=Vault(tmp_vault), sandbox=sandbox, scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "out of scope" in content.lower()


# === v3.10 phase A: write_note(kind=host) auto-expands scope =========


def test_write_note_host_auto_expands_scope_from_filename_slug(tmp_vault: Path) -> None:
    """Writing a Host note at hosts/logging.htb.md with an in-scope IP
    should auto-expand ScopeGuard so subsequent commands using the FQDN
    aren't blocked. The FQDN comes from the filename slug."""
    from hellhound.config import Scope
    from hellhound.guards.scope import ScopeGuard

    v = Vault(tmp_vault)
    guard = ScopeGuard(Scope(domains=[], ips=["10.129.53.88/32"], excluded=[]))

    dispatch_tool(
        "write_note",
        {
            "path": "hosts/logging.htb.md",
            "kind": "host",
            "frontmatter": {
                "hostname": "DC01",
                "ip": "10.129.53.88",
                "alive": True,
                "tech_stack": ["Windows", "AD"],
            },
            "body": "DC for logging.htb",
        },
        vault=v, sandbox=None, scope_guard=guard, audit=None,
    )

    # Before fix: this would raise ScopeViolation. After auto-expand: passes.
    guard.check("certipy find -u 'anonymous@logging.htb' -dc-ip 10.129.53.88")


def test_write_note_host_does_not_expand_when_ip_out_of_scope(tmp_vault: Path) -> None:
    """Defense in depth: a fabricated Host note with an out-of-scope IP must
    NOT escape scope. expand_to validates the IP independently."""
    from hellhound.config import Scope
    from hellhound.guards.scope import ScopeGuard, ScopeViolation

    v = Vault(tmp_vault)
    guard = ScopeGuard(Scope(domains=[], ips=["10.129.53.88/32"], excluded=[]))

    dispatch_tool(
        "write_note",
        {
            "path": "hosts/evil.com.md",
            "kind": "host",
            "frontmatter": {
                "hostname": "evil",
                "ip": "8.8.8.8",
                "alive": True,
                "tech_stack": ["whatever"],
            },
            "body": "fabricated",
        },
        vault=v, sandbox=None, scope_guard=guard, audit=None,
    )

    # evil.com must still be blocked
    with pytest.raises(ScopeViolation):
        guard.check("curl https://evil.com/")


def test_write_note_host_expands_hostname_when_fqdn_like(tmp_vault: Path) -> None:
    """If frontmatter.hostname IS itself an FQDN (contains '.'), expand it too."""
    from hellhound.config import Scope
    from hellhound.guards.scope import ScopeGuard

    v = Vault(tmp_vault)
    guard = ScopeGuard(Scope(domains=[], ips=["10.129.53.88/32"], excluded=[]))

    dispatch_tool(
        "write_note",
        {
            "path": "hosts/dc01.logging.htb.md",
            "kind": "host",
            "frontmatter": {
                "hostname": "dc01.logging.htb",
                "ip": "10.129.53.88",
                "alive": True,
                "tech_stack": ["AD"],
            },
            "body": "",
        },
        vault=v, sandbox=None, scope_guard=guard, audit=None,
    )

    # Both the slug AND the hostname FQDN should be allowed
    guard.check("nmap dc01.logging.htb")
