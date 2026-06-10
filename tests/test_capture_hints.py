"""R2: findings auto-capture nudges.

Two cheap (no extra LLM call) mechanisms, both surfaced inside tool
results so they reach the model on its next turn:

(a) propagation surfacing — writing a *confirmed* finding appends the
    deterministic next-move suggestions to the write_note result.
(b) capture hints — execute/http output that looks like a leaked secret
    appends a one-line nudge to write_note, deduped per engagement.

Targets the Devarea failure: DeepSeek touched creds / vuln versions over
100 steps but wrote 0 findings.
"""
from pathlib import Path
from unittest.mock import MagicMock

from hellhound.agent.tools import _capture_hints, dispatch_tool
from hellhound.vault import Vault


def _mock_sandbox_exec(stdout: str) -> MagicMock:
    sandbox = MagicMock()
    res = MagicMock()
    res.stdout = stdout
    res.exit_code = 0
    res.truncated = False
    sandbox.execute.return_value = res
    return sandbox


# --- _capture_hints (pure) ------------------------------------------------


def test_capture_hint_fires_on_bearer_token() -> None:
    out = _capture_hints("Authorization: Bearer abc123def456ghi", fired=None)
    assert "[CAPTURE]" in out


def test_capture_hint_fires_on_private_key_block() -> None:
    out = _capture_hints("-----BEGIN OPENSSH PRIVATE KEY-----\nMIIB", fired=None)
    assert "[CAPTURE]" in out


def test_capture_hint_fires_on_jwt() -> None:
    out = _capture_hints("token=eyJhbGciOiJIUzI1.eyJzdWIiOiIx.SflKxw", fired=None)
    assert "[CAPTURE]" in out


def test_capture_hint_silent_on_benign_output() -> None:
    out = _capture_hints("total 4\ndrwxr-xr-x 2 root root\nindex.html\n", fired=None)
    assert out == ""


def test_capture_hint_deduped_via_fired_set() -> None:
    fired: set[str] = set()
    first = _capture_hints("password=hunter2", fired=fired)
    second = _capture_hints("password=hunter2", fired=fired)
    assert "[CAPTURE]" in first
    assert second == ""


def test_capture_hint_no_dedup_when_fired_none() -> None:
    first = _capture_hints("password=hunter2", fired=None)
    second = _capture_hints("password=hunter2", fired=None)
    assert "[CAPTURE]" in first
    assert "[CAPTURE]" in second


# --- execute dispatch integration -----------------------------------------


def test_execute_result_includes_capture_hint() -> None:
    sandbox = _mock_sandbox_exec("-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIB\n")
    content, _ = dispatch_tool(
        "execute", {"cmd": "cat /root/.ssh/id_rsa"},
        vault=None, sandbox=sandbox, scope_guard=MagicMock(), audit=None,
    )
    assert "[CAPTURE]" in content
    assert "private key" in content.lower()


def test_execute_capture_hint_deduped_per_engagement() -> None:
    sandbox = _mock_sandbox_exec("Authorization: Bearer abc123def456ghi\n")
    sandbox._capture_hint_fired = set()  # real set => dedup is active
    scope = MagicMock()
    c1, _ = dispatch_tool(
        "execute", {"cmd": "x"},
        vault=None, sandbox=sandbox, scope_guard=scope, audit=None,
    )
    c2, _ = dispatch_tool(
        "execute", {"cmd": "x"},
        vault=None, sandbox=sandbox, scope_guard=scope, audit=None,
    )
    assert "[CAPTURE]" in c1
    assert "[CAPTURE]" not in c2


# --- write_note propagation surfacing -------------------------------------


def test_write_confirmed_xss_finding_appends_propagation(tmp_vault: Path) -> None:
    content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-xss.md", "kind": "finding",
            "frontmatter": {
                "id": "F-001", "title": "Reflected XSS in search",
                "host": "x.htb", "port": 443, "cvss": 6.1,
                "status": "confirmed", "cwe": "CWE-79",
                "evidence": [{
                    "kind": "http_request", "method": "GET",
                    "url": "/?q=<script>", "status": 200, "excerpt": "<script>",
                }],
            },
            "body": "xss body",
        },
        vault=Vault(tmp_vault), audit=None, sandbox=None, scope_guard=None,
    )
    assert is_error is False
    assert "[PROPAGATION]" in content
    assert "F-001" in content


def test_write_candidate_finding_no_propagation(tmp_vault: Path) -> None:
    content, is_error = dispatch_tool(
        "write_note",
        {
            "path": "findings/F-001-xss.md", "kind": "finding",
            "frontmatter": {
                "id": "F-001", "title": "Maybe XSS", "host": "x.htb",
                "port": 443, "cvss": 6.1, "status": "candidate", "cwe": "CWE-79",
                "evidence": [{
                    "kind": "http_request", "method": "GET",
                    "url": "/?q=x", "status": 200, "excerpt": "x",
                }],
            },
            "body": "xss body",
        },
        vault=Vault(tmp_vault), audit=None, sandbox=None, scope_guard=None,
    )
    assert is_error is False
    assert "[PROPAGATION]" not in content
