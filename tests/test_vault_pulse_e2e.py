"""v3.10 cross-layer e2e: pulse + enrichment + failure-capture compose.

End-to-end scenario:
  - Stub LLM emits hydra_brute (target=10.10.10.5, service=smb)
  - Stub dispatch returns "ALL passwords FAILED" with is_error=False
  - Layer 3 (capture_failure): classifies → writes notes/tried/hydra_smb_10.10.10.5.md
  - Layer 2 (inject_vault_context): prepends [VAULT CONTEXT for hydra_brute ...] header
  - Layer 1 (_build_pulse_suffix): reads vault, finds T=1 → appends [vault: T=1] suffix
  - Second LLM call receives a message containing both the context header and the
    vault pulse with T=1, proving all three layers compose correctly.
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


def _fake_dispatch_hydra_failure(
    name: str,
    args: dict[str, Any],
    *,
    vault: Any,
    sandbox: Any,
    scope_guard: Any,
    audit: Any,
) -> tuple[str, bool]:
    """Return hydra 'ALL passwords FAILED' output with is_error=False.

    is_error=False is critical: it lets Layer 2 (inject_vault_context) and
    Layer 1 (_attach_feedback_suffix / _build_pulse_suffix) fire.
    Layer 3 (capture_failure) fires regardless of is_error for hydra_brute.
    """
    if name == "hydra_brute":
        return (
            "[ATTEMPT] login admin 1 of 5\n"
            "[WARNING] ALL passwords FAILED, exit hydra\n",
            False,
        )
    return ("ok", False)


def test_full_v3_10_flow_hydra_pulse_enrichment(tmp_path: Path) -> None:
    """End-to-end: agent executes hydra_brute → ALL passwords FAILED →
    Layer 3 writes tried/ note → next LLM call's input includes
    Layer 1 [vault: T=1] suffix proving the cross-layer wiring.

    Also verifies Layer 2: the [VAULT CONTEXT for hydra_brute ...] header
    is present in the tool result fed to the second LLM call.
    """
    # 1. Set up empty vault (notes/tried will be auto-created by write_note).
    vault = _make_vault(tmp_path)

    # 2. Build stub LLM: emits hydra_brute tool call, then end_turn.
    stub_llm = _StubLLM([_make_hydra_tool_use_response(), _make_end_turn_response()])
    loop = _make_loop(vault, stub_llm, tmp_path)

    # 3. Run with hydra dispatch stub (is_error=False so L1+L2+L3 all fire).
    with patch("hellhound.agent.loop.dispatch_tool", side_effect=_fake_dispatch_hydra_failure):
        loop.run("go")

    # 4. Layer 3 assertion: tried/ note was written.
    tried_dir = vault.root / "notes" / "tried"
    tried = list(tried_dir.glob("*.md"))
    assert len(tried) == 1, f"Layer 3 must write exactly 1 tried/ note, got {len(tried)}: {tried}"
    assert "hydra_smb" in tried[0].name, (
        f"Layer 3 tried note must include 'hydra_smb' in name, got: {tried[0].name}"
    )

    # 5. Layer 1 + Layer 2 assertion: the second LLM call's input contains
    # the pulse suffix with T=1 and the VAULT CONTEXT header.
    assert len(stub_llm.received) == 2, (
        f"Expected 2 LLM calls (initial + after-tool), got {len(stub_llm.received)}"
    )
    follow_up_messages = stub_llm.received[1]

    # Collect all string content from the tool_result block(s) in the follow-up.
    blob = ""
    for msg in follow_up_messages:
        for block in msg.content:
            if hasattr(block, "content"):
                blob += str(block.content)

    # Layer 1: pulse suffix must appear with T=1 (one tried note written).
    assert "[vault: " in blob, (
        f"Layer 1 vault pulse missing from second LLM input; blob[:500]:\n{blob[:500]}"
    )
    assert "T=1" in blob, (
        f"Layer 1 pulse must include T=1 after Layer 3 wrote the tried note; blob[:500]:\n{blob[:500]}"
    )

    # Layer 2: VAULT CONTEXT header must appear (target=10.10.10.5 since vault has no creds/findings).
    assert "[VAULT CONTEXT for hydra_brute" in blob, (
        f"Layer 2 VAULT CONTEXT header missing; blob[:500]:\n{blob[:500]}"
    )
