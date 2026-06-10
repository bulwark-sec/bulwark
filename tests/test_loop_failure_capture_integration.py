"""Integration: AgentLoop wires capture_failure into the tool-result loop (T4).

Approach: mock dispatch_tool at module level so it returns an ldapsearch
access-denied output, then assert that vault/notes/tried/ gets the note.
This proves capture_failure is invoked from inside _run_steps without
requiring Docker or a real LLM.
"""
from pathlib import Path
from typing import Any
from unittest.mock import patch

from hellhound.agent.loop import AgentLoop
from hellhound.audit.log import AuditLog
from hellhound.config import Scope
from hellhound.guards.cost import CostGuard
from hellhound.guards.scope import ScopeGuard
from hellhound.llm.base import Message, Response, TextBlock, ToolUseBlock, Usage
from hellhound.vault.store import Vault


class _StubLLM:
    """Emit responses in order; return end_turn on the second call."""

    def __init__(self, responses: list[Response]) -> None:
        self._responses = list(responses)

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[Any],
        max_tokens: int = 4096,
    ) -> Response:
        return self._responses.pop(0)


class _StubSandbox:
    """Minimal sandbox stub; execute() is never called (dispatch_tool is mocked)."""

    def execute(self, cmd: str, timeout: int = 300) -> Any:
        raise AssertionError("Sandbox.execute should not be called in this test")  # pragma: no cover


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    (vault_root / "INDEX.md").write_text("# Empty\n")
    return Vault(vault_root)


def _make_loop(vault: Vault, llm: _StubLLM, tmp_path: Path) -> AgentLoop:
    scope = Scope(ips=["10.10.10.5"])
    scope_guard = ScopeGuard(scope)
    # Budget must exceed _PRE_CALL_OUTPUT_ESTIMATE (100 000 tokens at $15/MTok = $1.50)
    # so we use $5.00 to let both LLM calls land without the pre-call gate firing.
    cost_guard = CostGuard(budget_usd=5.0, model="claude-sonnet-4-6")
    audit = AuditLog(tmp_path / "audit.jsonl")
    sandbox = _StubSandbox()
    return AgentLoop(
        llm=llm,  # type: ignore[arg-type]
        model="claude-sonnet-4-6",
        vault=vault,
        sandbox=sandbox,  # type: ignore[arg-type]
        scope_guard=scope_guard,
        cost_guard=cost_guard,
        audit=audit,
        system_prompt="system",
        max_steps=5,
    )


def _make_tool_use_response() -> Response:
    """First LLM response: call execute with an ldapsearch command."""
    return Response(
        content=[
            ToolUseBlock(
                id="tu-001",
                name="execute",
                input={"cmd": "ldapsearch -x -H ldap://10.10.10.5 -b 'dc=domain,dc=local' '(objectClass=user)'"},
            )
        ],
        stop_reason="tool_use",
        usage=Usage(input_tokens=100, output_tokens=50),
    )


def _make_end_turn_response() -> Response:
    """Second LLM response: plain text end_turn."""
    return Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=120, output_tokens=10),
    )


def _fake_dispatch_tool(
    name: str,
    args: dict[str, Any],
    *,
    vault: Any,
    sandbox: Any,
    scope_guard: Any,
    audit: Any,
) -> tuple[str, bool]:
    """Return an ldapsearch access-denied error for every call."""
    return ("ldap_bind: Invalid credentials (49)\naccess denied\n", True)


def test_loop_captures_ldapsearch_access_denied(tmp_path: Path) -> None:
    """When the loop dispatches execute(ldapsearch …) that returns access denied,
    capture_failure must write a vault/notes/tried/ldapsearch_user_enum_*.md file.
    """
    vault = _make_vault(tmp_path)
    llm = _StubLLM([_make_tool_use_response(), _make_end_turn_response()])
    loop = _make_loop(vault, llm, tmp_path)

    with patch("hellhound.agent.loop.dispatch_tool", side_effect=_fake_dispatch_tool):
        loop.run("go")

    tried_dir = vault.root / "notes" / "tried"
    tried_notes = list(tried_dir.glob("*.md"))
    assert len(tried_notes) == 1, f"expected 1 tried note, got {len(tried_notes)}: {tried_notes}"
    assert "ldapsearch_user_enum" in tried_notes[0].name, (
        f"expected 'ldapsearch_user_enum' in filename, got {tried_notes[0].name}"
    )


def test_capture_failure_sees_raw_content_not_enrichment_header(tmp_path: Path) -> None:
    """capture_failure must receive the raw tool output, not the post-enrichment
    content. Otherwise _short_reason captures the [VAULT CONTEXT ...] header
    line as the reason — observed bug from HTB Logging field test 2026-05-11.

    Setup: write a Host note FIRST so inject_vault_context emits a non-empty
    header. Then dispatch a hydra_brute that 'fails' — the tried/ note's body
    should contain the real failure substring, not 'VAULT CONTEXT'.
    """
    from hellhound.vault.schema import Host

    vault = _make_vault(tmp_path)
    # Pre-write a host so enrichment has something to inject
    vault.write_note(
        "hosts/10.10.10.5.md",
        Host(hostname="10.10.10.5", ip="10.10.10.5", alive=True, tech_stack=["smb"]),
        "",
    )

    def _hydra_failed(
        name: str, args: dict[str, Any], *,
        vault: Any, sandbox: Any, scope_guard: Any, audit: Any,
    ) -> tuple[str, bool]:
        # hydra returns is_error=False but body contains failure marker —
        # classifier picks it up
        return ("[ATTEMPT] login 1 of 5\n[WARNING] ALL passwords FAILED, exit hydra\n", False)

    # Stub LLM emitting one hydra_brute call then end_turn
    hydra_call = Response(
        content=[ToolUseBlock(id="tu_h", name="hydra_brute",
                              input={"target": "10.10.10.5", "service": "smb"})],
        stop_reason="tool_use",
        usage=Usage(input_tokens=10, output_tokens=10,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    llm = _StubLLM([hydra_call, _make_end_turn_response()])
    loop = _make_loop(vault, llm, tmp_path)

    with patch("hellhound.agent.loop.dispatch_tool", side_effect=_hydra_failed):
        loop.run("go")

    tried_dir = vault.root / "notes" / "tried"
    tried_notes = list(tried_dir.glob("*.md"))
    assert len(tried_notes) == 1
    body = tried_notes[0].read_text()
    # Body's "Tried at step ... → <reason>." line must NOT contain VAULT CONTEXT
    assert "VAULT CONTEXT" not in body, (
        f"capture_failure must see raw content; tried note body leaked enrichment: {body!r}"
    )


def test_loop_does_not_capture_successful_tool(tmp_path: Path) -> None:
    """Successful (non-error, no fail marker) tool results must not create tried notes."""
    vault = _make_vault(tmp_path)
    llm = _StubLLM([_make_tool_use_response(), _make_end_turn_response()])
    loop = _make_loop(vault, llm, tmp_path)

    def _success_dispatch(
        name: str,
        args: dict[str, Any],
        *,
        vault: Any,
        sandbox: Any,
        scope_guard: Any,
        audit: Any,
    ) -> tuple[str, bool]:
        return ("10.10.10.5 is reachable\n", False)

    with patch("hellhound.agent.loop.dispatch_tool", side_effect=_success_dispatch):
        loop.run("go")

    tried_dir = vault.root / "notes" / "tried"
    tried_notes = list(tried_dir.glob("*.md"))
    assert len(tried_notes) == 0, (
        f"expected 0 tried notes for success, got {len(tried_notes)}: {tried_notes}"
    )
