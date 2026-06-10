"""Integration: AgentLoop prepends VAULT CONTEXT header before tool result (T11)."""
from pathlib import Path
from typing import Any
from unittest.mock import patch

from hellhound.agent.loop import AgentLoop
from hellhound.audit.log import AuditLog
from hellhound.config import Scope
from hellhound.guards.cost import CostGuard
from hellhound.guards.scope import ScopeGuard
from hellhound.llm.base import Message, Response, TextBlock, ToolUseBlock, Usage
from hellhound.vault.schema import Credential
from hellhound.vault.store import Vault


class _StubLLM:
    """Emit responses in order; record every call so tests can inspect messages."""

    def __init__(self, responses: list[Response]) -> None:
        self._responses = list(responses)
        self.received: list[list[Message]] = []

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[Any],
        max_tokens: int = 4096,
    ) -> Response:
        self.received.append(list(messages))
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


def _make_hydra_tool_use_response() -> Response:
    """First LLM response: call hydra_brute against 10.10.10.5 smb."""
    return Response(
        content=[
            ToolUseBlock(
                id="tu-001",
                name="hydra_brute",
                input={"target": "10.10.10.5", "service": "smb", "port": 445},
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


def test_loop_prepends_vault_context_for_hydra(tmp_path: Path) -> None:
    """When hydra_brute is dispatched, the tool result fed back to the LLM
    must include the [VAULT CONTEXT for hydra_brute target=...] header
    listing matching creds.
    """
    # 1. Set up vault with a matching cred for 10.10.10.5
    vault = _make_vault(tmp_path)
    cred = Credential(
        host="10.10.10.5",
        service="smb",
        port=445,
        username="admin",
        password="admin",
    )
    vault.write_note("creds/smb-admin.md", cred, "")

    # 2. Build loop + stub LLM
    stub_llm = _StubLLM([_make_hydra_tool_use_response(), _make_end_turn_response()])
    loop = _make_loop(vault, stub_llm, tmp_path)

    # 3. Patch dispatch_tool so hydra returns a known string
    with patch(
        "hellhound.agent.loop.dispatch_tool",
        return_value=("hydra ran (test stub)", False),
    ):
        loop.run("go")

    # 4. Inspect the second LLM call's messages — the tool result content
    # should contain the VAULT CONTEXT header.
    assert len(stub_llm.received) == 2, (
        f"expected initial call + after-tool call, got {len(stub_llm.received)}"
    )
    follow_up = stub_llm.received[1]
    blob = ""
    for msg in follow_up:
        for block in msg.content:
            if hasattr(block, "content"):
                blob += str(block.content)

    # hydra_brute _enrichment_target returns (host, None), so display is host-only
    assert "[VAULT CONTEXT for hydra_brute target=10.10.10.5]" in blob, (
        f"VAULT CONTEXT header missing; got:\n{blob[:500]}"
    )
    assert "admin:admin" in blob, (
        f"Expected cred 'admin:admin' in blob; got:\n{blob[:500]}"
    )


def test_loop_no_vault_context_on_error(tmp_path: Path) -> None:
    """When dispatch_tool returns is_error=True, no VAULT CONTEXT should be prepended."""
    vault = _make_vault(tmp_path)
    cred = Credential(
        host="10.10.10.5",
        service="smb",
        port=445,
        username="admin",
        password="admin",
    )
    vault.write_note("creds/smb-admin2.md", cred, "")

    stub_llm = _StubLLM([_make_hydra_tool_use_response(), _make_end_turn_response()])
    loop = _make_loop(vault, stub_llm, tmp_path)

    with patch(
        "hellhound.agent.loop.dispatch_tool",
        return_value=("scope violation: target excluded", True),
    ):
        loop.run("go")

    assert len(stub_llm.received) == 2
    follow_up = stub_llm.received[1]
    blob = ""
    for msg in follow_up:
        for block in msg.content:
            if hasattr(block, "content"):
                blob += str(block.content)

    assert "[VAULT CONTEXT" not in blob, (
        f"VAULT CONTEXT must not appear on error; got:\n{blob[:500]}"
    )
