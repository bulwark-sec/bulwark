"""Tests for the AgentLoop with mocked LLM responses."""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.loop import AgentLoop, LoopStats
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import CostGuard, ScopeGuard
from hellhound.llm import (
    LLMClient,
    Response,
    TextBlock,
    ToolUseBlock,
    Usage,
)
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault


def _llm_returns(*responses: Response) -> MagicMock:
    """Return a fake LLMClient that yields the given responses in order."""
    iter_responses = iter(responses)
    fake = MagicMock(spec=LLMClient)
    fake.complete.side_effect = lambda *a, **kw: next(iter_responses)
    return fake


def _make_loop(tmp_vault: Path, tmp_path: Path, llm: MagicMock, **overrides: Any) -> AgentLoop:
    """Build an AgentLoop with sensible test defaults; override any kwarg."""
    kwargs: dict[str, Any] = {
        "llm": llm,
        "model": "claude-sonnet-4-6",
        "vault": Vault(tmp_vault),
        "sandbox": MagicMock(),
        "scope_guard": ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[])),
        "cost_guard": CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        "audit": AuditLog(tmp_path / "audit.jsonl"),
        "system_prompt": "you are hellhound",
        "max_steps": 5,
    }
    kwargs.update(overrides)
    return AgentLoop(**kwargs)


# --- Termination & happy path ---

def test_loop_terminates_on_end_turn(tmp_vault: Path, tmp_path: Path) -> None:
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="all done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        )
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    final = loop.run(initial_user_message="recon acme.com")
    assert "all done" in final
    assert fake_llm.complete.call_count == 1


def test_loop_executes_tool_then_continues(tmp_vault: Path, tmp_path: Path) -> None:
    fake_sandbox = MagicMock()
    fake_sandbox.execute.return_value = ExecResult(
        stdout="alive\n", stderr="", exit_code=0, truncated=False
    )
    fake_llm = _llm_returns(
        Response(
            content=[ToolUseBlock(id="tu_1", name="execute", input={"cmd": "curl https://acme.com"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=20, output_tokens=10),
        ),
        Response(
            content=[TextBlock(text="done after tool")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=30, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, sandbox=fake_sandbox)
    final = loop.run(initial_user_message="probe")
    fake_sandbox.execute.assert_called_once()
    assert "done after tool" in final
    assert fake_llm.complete.call_count == 2


# --- Budget enforcement ---

def test_loop_kills_post_call_when_check_fires(tmp_vault: Path, tmp_path: Path) -> None:
    """Post-spend budget check: huge usage in one call → kill on next iteration."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="hi")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10_000_000, output_tokens=10_000_000),
        )
    )
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        cost_guard=CostGuard(budget_usd=0.01, model="claude-sonnet-4-6"),
    )
    final = loop.run(initial_user_message="x")
    assert "budget" in final.lower()


def test_loop_kills_pre_call_when_will_exceed(tmp_vault: Path, tmp_path: Path) -> None:
    """Pre-call gate: starting with already-spent budget should kill BEFORE
    making the LLM call rather than incurring one more call."""
    cost = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    cost.record(input_tokens=3_000_000, output_tokens=0)  # $9 spent
    fake_llm = MagicMock(spec=LLMClient)
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, cost_guard=cost)
    final = loop.run(initial_user_message="x")
    # Loop must not have called the LLM
    fake_llm.complete.assert_not_called()
    assert "budget" in final.lower()


# --- Egress runtime re-check (H1: TOCTOU) ---

def _tool_then_done() -> MagicMock:
    """LLM that emits one tool_use (advances to step 1) then end_turn."""
    return _llm_returns(
        Response(
            content=[ToolUseBlock(id="tu_1", name="execute",
                                  input={"cmd": "curl https://acme.com"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
        Response(
            content=[TextBlock(text="reached step 1 LLM call")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )


def test_loop_stops_on_egress_drift_when_due(tmp_vault: Path, tmp_path: Path) -> None:
    """H1 regression: egress was verified once at setup and never again. With a
    0s recheck interval (always due) the loop re-verifies before the next action
    and stops fail-closed the moment the container's exit IP drifts."""
    from hellhound.guards import EgressDrift

    egress = MagicMock()
    egress.verify_from_sandbox.side_effect = EgressDrift(
        "egress drift (container): expected 1.2.3.4, observed 8.8.8.8"
    )
    fake_sandbox = MagicMock()
    fake_sandbox.execute.return_value = ExecResult(
        stdout="ok\n", stderr="", exit_code=0, truncated=False
    )
    fake_llm = _tool_then_done()
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        sandbox=fake_sandbox, egress_guard=egress,
        egress_recheck_interval_s=0.0, max_steps=10,
    )
    final = loop.run(initial_user_message="probe")
    assert "egress" in final.lower()
    egress.verify_from_sandbox.assert_called()  # the re-check ran
    # The recheck fires before the first LLM call → we stop before any call.
    assert fake_llm.complete.call_count == 0


def test_egress_recheck_is_wall_clock_gated(tmp_vault: Path, tmp_path: Path) -> None:
    """S1: the recheck is time-based, not per-step. With a long interval it does
    NOT fire during a short run — so detection latency is bounded by wall-clock,
    not by how many (fast) steps elapsed."""
    egress = MagicMock()
    egress.verify_from_sandbox.side_effect = AssertionError("should not recheck")
    fake_sandbox = MagicMock()
    fake_sandbox.execute.return_value = ExecResult(
        stdout="ok\n", stderr="", exit_code=0, truncated=False
    )
    loop = _make_loop(
        tmp_vault, tmp_path, _tool_then_done(),
        sandbox=fake_sandbox, egress_guard=egress,
        egress_recheck_interval_s=9999.0, max_steps=10,
    )
    final = loop.run(initial_user_message="probe")
    assert "reached step 1" in final  # ran to completion
    egress.verify_from_sandbox.assert_not_called()  # interval hadn't elapsed


def test_loop_continues_when_egress_stable(tmp_vault: Path, tmp_path: Path) -> None:
    """Sanity counter-test: a stable egress must not abort the run."""
    egress = MagicMock()
    egress.verify_from_sandbox.return_value = "1.2.3.4"  # no drift
    fake_sandbox = MagicMock()
    fake_sandbox.execute.return_value = ExecResult(
        stdout="ok\n", stderr="", exit_code=0, truncated=False
    )
    loop = _make_loop(
        tmp_vault, tmp_path, _tool_then_done(),
        sandbox=fake_sandbox, egress_guard=egress,
        egress_recheck_interval_s=0.0, max_steps=10,
    )
    final = loop.run(initial_user_message="probe")
    assert "egress" not in final.lower()
    egress.verify_from_sandbox.assert_called()  # re-check ran but passed


def test_loop_skips_egress_recheck_when_no_guard(tmp_vault: Path, tmp_path: Path) -> None:
    """Default (no egress_guard) keeps V1 behavior — no re-check attempted."""
    loop = _make_loop(tmp_vault, tmp_path, _tool_then_done(), max_steps=10)
    final = loop.run(initial_user_message="probe")
    assert "reached step 1" in final  # ran past step 1 normally


def test_pre_call_gate_counts_initial_context_on_first_step(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """L2: the first step's pre-call budget gate used _last_input_tokens=0, so a
    large initial context (system prompt + bootstrap) wasn't estimated and the
    first call slipped through even on a tiny budget. Seeding the estimate makes
    the gate fire on step 1 before the call."""
    fake_llm = MagicMock(spec=LLMClient)
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        system_prompt="x" * 400_000,  # ~100k estimated input tokens
        cost_guard=CostGuard(budget_usd=1.6, model="claude-sonnet-4-6"),
    )
    final = loop.run(initial_user_message="go")
    # Estimated input (~100k tok @ $3/Mtok = $0.30) + output estimate ($1.50)
    # = $1.80 > $1.60 budget → gated before any call. Seed=0 would see only
    # $1.50 and proceed.
    fake_llm.complete.assert_not_called()
    assert "budget" in final.lower()


# --- Step limit ---

def test_loop_respects_max_steps(tmp_vault: Path, tmp_path: Path) -> None:
    """LLM keeps emitting tool_use forever — loop must stop at max_steps."""
    def make_response() -> Response:
        return Response(
            content=[ToolUseBlock(id="tu", name="list_notes", input={})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=5, output_tokens=5),
        )
    fake_llm = MagicMock(spec=LLMClient)
    fake_llm.complete.side_effect = lambda *a, **kw: make_response()
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, max_steps=3)
    loop.run(initial_user_message="loop forever")
    assert fake_llm.complete.call_count == 3


# --- Error paths ---

def test_loop_handles_llm_exception_cleanly(tmp_vault: Path, tmp_path: Path) -> None:
    fake_llm = MagicMock(spec=LLMClient)
    fake_llm.complete.side_effect = RuntimeError("anthropic 500")
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    final = loop.run(initial_user_message="x")
    assert "llm error" in final.lower()
    assert "500" in final


def test_loop_handles_refusal_stop_reason(tmp_vault: Path, tmp_path: Path) -> None:
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="I cannot help with that.")],
            stop_reason="refusal",
            usage=Usage(input_tokens=10, output_tokens=5),
        )
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    final = loop.run(initial_user_message="x")
    # Refusal terminates the loop cleanly with the refusal text + audit event
    assert "cannot help" in final.lower()


def test_loop_handles_max_tokens_stop_reason(tmp_vault: Path, tmp_path: Path) -> None:
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="this was cut off because")],
            stop_reason="max_tokens",
            usage=Usage(input_tokens=10, output_tokens=4096),
        )
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    final = loop.run(initial_user_message="x")
    # Loop terminates and the partial text is returned
    assert "cut off" in final.lower()


# --- Audit log integration ---

def test_loop_records_session_lifecycle_in_audit(tmp_vault: Path, tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=5, output_tokens=5),
        )
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, audit=AuditLog(audit_path))
    loop.run(initial_user_message="hello")
    audit = AuditLog(audit_path)
    events = [e["event"] for e in audit.iter_entries()]
    assert "session.start" in events
    assert "session.end" in events


def test_loop_records_cost_per_step(tmp_vault: Path, tmp_path: Path) -> None:
    """Every LLM call must result in cost_guard.record() being invoked."""
    cost = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="ok")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=1_000, output_tokens=500),
        )
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, cost_guard=cost)
    loop.run(initial_user_message="x")
    assert cost.spent_usd > 0  # 1k input + 500 output recorded


# --- Tool dispatch integration ---

def test_loop_passes_tool_results_back_to_llm(tmp_vault: Path, tmp_path: Path) -> None:
    fake_sandbox = MagicMock()
    fake_sandbox.execute.return_value = ExecResult(
        stdout="output-from-tool", stderr="", exit_code=0, truncated=False
    )
    fake_llm = _llm_returns(
        Response(
            content=[ToolUseBlock(id="tu_1", name="execute", input={"cmd": "echo hi"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
        Response(
            content=[TextBlock(text="acknowledged")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    # Need a scope that allows the cmd to pass scope_guard
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        sandbox=fake_sandbox,
        scope_guard=ScopeGuard(Scope(domains=[], ips=[], excluded=[])),  # empty scope; echo has no targets
    )
    loop.run(initial_user_message="run echo")
    # Second LLM call should have a user message containing the tool result
    second_call_kwargs = fake_llm.complete.call_args_list[1].kwargs
    messages = second_call_kwargs.get("messages") or fake_llm.complete.call_args_list[1].args[1]
    last = messages[-1]
    assert last.role == "user"
    # Last message content should include a ToolResultBlock with our output
    from hellhound.llm import ToolResultBlock
    tool_results = [b for b in last.content if isinstance(b, ToolResultBlock)]
    assert len(tool_results) == 1
    assert "output-from-tool" in tool_results[0].content


# --- V0.5: LoopStats and feedback suffix ------------------------------------

def test_loop_stats_track_findings_notes_errors(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """LoopStats counts notes, findings, and tool errors as they happen."""
    from hellhound.agent.loop import LoopStats

    stats = LoopStats(max_steps=30)
    assert stats.notes_written == 0
    assert stats.findings_written == 0
    assert stats.tool_errors == 0
    assert stats.step == 0

    stats.update(tool_name="write_note", tool_args={"kind": "finding"}, is_error=False)
    assert stats.notes_written == 1
    assert stats.findings_written == 1

    stats.update(tool_name="write_note", tool_args={"kind": "host"}, is_error=False)
    assert stats.notes_written == 2
    assert stats.findings_written == 1

    stats.update(tool_name="execute", tool_args={"cmd": "x"}, is_error=True)
    assert stats.tool_errors == 1


def test_feedback_suffix_appended_to_tool_results(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """Each successful tool.result.content gets `[steps: ... · ...]` appended."""
    from hellhound.agent.loop import LoopStats, _attach_feedback_suffix
    from hellhound.vault.store import Vault

    vault = Vault(tmp_vault)
    stats = LoopStats(max_steps=30)
    stats.step = 12
    stats.notes_written = 1
    stats.findings_written = 0
    stats.spent_usd = 0.04

    out = _attach_feedback_suffix("exit_code=0\n---STDOUT---\nbody", stats, vault)
    assert out.startswith("exit_code=0\n---STDOUT---\nbody")
    # steps line is always the first suffix; for empty vault there is no pulse line
    steps_line = next(
        line for line in out.splitlines() if line.startswith("[steps:")
    )
    assert steps_line.startswith("[steps: 12/30")
    assert "findings: 0" in steps_line
    assert "notes: 1" in steps_line
    assert "spent: $0.04" in steps_line


def test_loop_attaches_suffix_only_to_successful_tool_results(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """End-to-end: in a loop run, successful tool results carry the suffix."""
    from hellhound.agent.loop import AgentLoop
    from hellhound.audit import AuditLog
    from hellhound.config import Scope
    from hellhound.guards import CostGuard, ScopeGuard
    from hellhound.llm import (
        Response,
        TextBlock,
        ToolUseBlock,
        Usage,
    )
    from hellhound.vault import Vault

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    vault = Vault(tmp_vault)
    scope_guard = ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[]))
    cost_guard = CostGuard(budget_usd=10.0, model="claude-sonnet-4-6")

    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )

    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [
        Response(
            content=[ToolUseBlock(id="t1", name="execute", input={"cmd": "id"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]

    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=vault, sandbox=sandbox_mock,
        scope_guard=scope_guard, cost_guard=cost_guard, audit=audit,
        system_prompt="sys", max_steps=30,
    )
    loop.run("go")

    second_call_messages = llm_mock.complete.call_args_list[1].kwargs["messages"]
    tool_result_msg = second_call_messages[-1]
    tool_result_block = tool_result_msg.content[0]
    assert "[steps:" in tool_result_block.content
    assert "spent:" in tool_result_block.content


# --- V0.5: soft checkpoint injection -----------------------------------------

def test_no_checkpoint_at_step_0(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """The first llm.complete call must NOT contain a checkpoint message."""
    from hellhound.agent.loop import AgentLoop
    from hellhound.audit import AuditLog
    from hellhound.config import Scope
    from hellhound.guards import CostGuard, ScopeGuard
    from hellhound.llm import Response, TextBlock, Usage
    from hellhound.vault import Vault

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[TextBlock(text="bye")], stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )

    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
    )
    loop.run("hello")

    first_call_messages = llm_mock.complete.call_args_list[0].kwargs["messages"]
    # Should be exactly the initial user message — no checkpoint injected.
    assert len(first_call_messages) == 1
    body = first_call_messages[0].content[0].text
    assert "[CHECKPOINT" not in body


def test_checkpoint_injected_at_step_5(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """At step 5 (interval = 5), the loop must inject a [CHECKPOINT @ step 5/N] message."""
    from hellhound.agent.loop import AgentLoop
    from hellhound.audit import AuditLog
    from hellhound.config import Scope
    from hellhound.guards import CostGuard, ScopeGuard
    from hellhound.llm import (
        Response,
        TextBlock,
        ToolUseBlock,
        Usage,
    )
    from hellhound.vault import Vault

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )

    # 5 tool_use responses then end_turn — total 6 LLM calls.
    tool_response = Response(
        content=[ToolUseBlock(id="t", name="execute", input={"cmd": "id"})],
        stop_reason="tool_use",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    end_response = Response(
        content=[TextBlock(text="done")], stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [tool_response] * 5 + [end_response]

    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=sandbox_mock,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
    )
    loop.run("recon 1.2.3.4")

    # The 6th call (step=5) must have a checkpoint injected as the last
    # message before the assistant content the model is replying to.
    call_5_messages = llm_mock.complete.call_args_list[5].kwargs["messages"]
    # Find the checkpoint message — it's a user message with "[CHECKPOINT" in text.
    checkpoint_msgs = [
        m for m in call_5_messages
        if m.role == "user"
        and m.content
        and isinstance(m.content[0], TextBlock)
        and "[CHECKPOINT" in m.content[0].text
    ]
    assert len(checkpoint_msgs) == 1
    body = checkpoint_msgs[0].content[0].text
    assert "step 5/30" in body
    # New checkpoint format: live vault state + per-session counters
    assert "Progress:" in body
    assert "findings" in body
    assert "end_turn" in body  # the explicit instruction to terminate if done


def test_checkpoint_message_includes_current_stats(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """The injected checkpoint message reflects the current LoopStats values
    AND the live vault state (counted at checkpoint-build time, not just
    the per-session counter)."""
    from hellhound.agent.loop import LoopStats, _build_checkpoint_message
    from hellhound.vault import Vault

    stats = LoopStats(max_steps=30)
    stats.step = 5
    stats.findings_written = 1
    stats.notes_written = 3
    stats.spent_usd = 0.07

    vault = Vault(tmp_vault)
    msg = _build_checkpoint_message(stats, vault)
    assert msg.role == "user"
    block = msg.content[0]
    assert isinstance(block, TextBlock)
    body = block.text
    assert "[CHECKPOINT @ step 5/30]" in body
    # Live vault state (empty in this test, but the line should mention each kind)
    assert "0 hosts" in body
    assert "0 services" in body
    assert "0 findings" in body
    assert "0 creds" in body
    assert "$0.07" in body
    # Per-session counters still surface
    assert "3 writes" in body
    assert "0 tool errors" in body


def test_checkpoint_message_reads_live_vault_counts(tmp_vault: Path) -> None:
    """Vault state counted at build time, not derived from LoopStats —
    so a resumed run with prior writes shows the real total."""
    from hellhound.agent.loop import LoopStats, _build_checkpoint_message
    from hellhound.vault import Vault

    # Simulate prior writes by creating dummy vault notes
    (tmp_vault / "hosts" / "1.2.3.4.md").write_text(
        "---\nhostname: x\nip: 1.2.3.4\nalive: true\n---\n"
    )
    (tmp_vault / "findings" / "F-001-test.md").write_text(
        "---\nid: F-001\ntitle: t\nhost: x\nport: 80\ncvss: 5.0\n"
        "status: candidate\nevidence: poc\n---\n"
    )

    stats = LoopStats(max_steps=30)
    stats.step = 10
    msg = _build_checkpoint_message(stats, Vault(tmp_vault))
    block = msg.content[0]
    assert isinstance(block, TextBlock)
    body = block.text
    assert "1 hosts" in body
    assert "1 findings" in body


def _checkpoint_body(stats: "LoopStats", tmp_vault: Path) -> str:
    from hellhound.agent.loop import _build_checkpoint_message
    from hellhound.vault import Vault
    block = _build_checkpoint_message(stats, Vault(tmp_vault)).content[0]
    assert isinstance(block, TextBlock)
    return block.text


def test_checkpoint_warns_on_breadth_first_thrash(tmp_vault: Path) -> None:
    """Many tool calls since the last finding => the depth-first warning fires.
    This is the live-run failure mode (sprayed recon, never drilled a lead)."""
    from hellhound.agent.loop import LoopStats

    stats = LoopStats(max_steps=200)
    stats.step = 30
    stats.tool_calls = 20
    stats.tool_calls_at_last_finding = 2  # 18 calls since last finding
    body = _checkpoint_body(stats, tmp_vault)
    assert "THRASH" in body
    assert "18 tool calls" in body


def test_checkpoint_warns_on_zero_findings_deep(tmp_vault: Path) -> None:
    """No finding at all, deep into the run => warn even if call-count is low."""
    from hellhound.agent.loop import LoopStats

    stats = LoopStats(max_steps=200)
    stats.step = 18  # >= _THRASH_NO_FINDING_STEP
    stats.tool_calls = 5
    body = _checkpoint_body(stats, tmp_vault)  # empty vault => 0 findings
    assert "THRASH" in body


def test_checkpoint_no_thrash_when_progressing(tmp_vault: Path) -> None:
    """Recent finding + few calls since => normal checkpoint, no warning."""
    from hellhound.agent.loop import LoopStats

    stats = LoopStats(max_steps=200)
    stats.step = 8
    stats.tool_calls = 10
    stats.tool_calls_at_last_finding = 8  # only 2 calls since last finding
    body = _checkpoint_body(stats, tmp_vault)
    assert "THRASH" not in body
    assert "[CHECKPOINT @ step 8/200]" in body


def test_loopstats_counts_execute_vs_cascade() -> None:
    from hellhound.agent.loop import _ENGINE_STEP_NAMES

    cascade = next(iter(_ENGINE_STEP_NAMES))
    stats = LoopStats(max_steps=200)
    stats.update(tool_name="execute", tool_args={}, is_error=False)
    stats.update(tool_name="execute", tool_args={}, is_error=False)
    stats.update(tool_name=cascade, tool_args={}, is_error=False)
    stats.update(tool_name="write_note", tool_args={"kind": "host"}, is_error=False)
    assert stats.execute_calls == 2
    assert stats.engine_step_calls == 1


def test_checkpoint_routing_nudge_fires_on_raw_execute(tmp_vault: Path) -> None:
    """Heavy raw execute + ~no cascades => nudge to route to a structured tool."""
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.execute_calls = 20
    stats.engine_step_calls = 0
    stats.tool_calls = 20
    stats.tool_calls_at_last_finding = 18  # not thrashing — isolate routing
    stats.findings_written = 1
    body = _checkpoint_body(stats, tmp_vault)
    assert "TOOL ROUTING" in body


def test_checkpoint_no_routing_nudge_when_using_cascades(tmp_vault: Path) -> None:
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.execute_calls = 20
    stats.engine_step_calls = 4  # routing to cascades — no nudge
    stats.tool_calls = 24
    stats.tool_calls_at_last_finding = 22
    stats.findings_written = 1
    body = _checkpoint_body(stats, tmp_vault)
    assert "TOOL ROUTING" not in body


# --- EXPLOIT-3: weaponize-first checkpoint nudge --------------------------


def _write_chain_finding(tmp_vault: Path, *, status: str = "candidate") -> None:
    """Write a finding that maps a known exploit chain (Next.js CVE)."""
    (tmp_vault / "findings" / "F-009-nextjs.md").write_text(
        "---\nid: F-009\ntitle: CVE-2025-29927 Next.js middleware bypass\n"
        f"host: 10.129.17.119\nport: 3000\ncvss: 9.1\nstatus: {status}\n"
        "evidence: poc\n---\n"
    )


def test_checkpoint_weaponize_nudge_fires_on_bruteforce_with_unweaponized(
    tmp_vault: Path,
) -> None:
    """Brute-forcing while a chain-mappable finding's playbook is un-run =>
    the strongest nudge orders the agent to weaponize first."""
    _write_chain_finding(tmp_vault)
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.bruteforce_calls = 3
    body = _checkpoint_body(stats, tmp_vault)
    assert "WEAPONIZE FIRST" in body
    assert 'run_playbook(name="nextjs_middleware_bypass")' in body
    assert "F-009" in body


def test_checkpoint_no_weaponize_nudge_when_playbook_already_run(
    tmp_vault: Path,
) -> None:
    """Once the matching playbook has run, brute-force is a legitimate next
    move — no nudge (avoids nagging after the chain was genuinely tried)."""
    _write_chain_finding(tmp_vault)
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.bruteforce_calls = 5
    stats.playbooks_run = {"nextjs_middleware_bypass"}
    body = _checkpoint_body(stats, tmp_vault)
    assert "WEAPONIZE FIRST" not in body


def test_checkpoint_no_weaponize_nudge_without_bruteforce(tmp_vault: Path) -> None:
    """A chain finding alone doesn't nag — only brute-force drift triggers it."""
    _write_chain_finding(tmp_vault)
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.bruteforce_calls = 0
    body = _checkpoint_body(stats, tmp_vault)
    assert "WEAPONIZE FIRST" not in body


def test_checkpoint_no_weaponize_nudge_when_nothing_to_weaponize(
    tmp_vault: Path,
) -> None:
    """Brute-forcing with no chain-mappable finding => no false nudge."""
    stats = LoopStats(max_steps=200)
    stats.step = 20
    stats.bruteforce_calls = 5
    body = _checkpoint_body(stats, tmp_vault)  # empty vault
    assert "WEAPONIZE FIRST" not in body


def test_loopstats_counts_bruteforce_and_playbooks() -> None:
    stats = LoopStats(max_steps=200)
    stats.update(tool_name="execute",
                 tool_args={"cmd": "hydra -l root -P rockyou.txt ssh://x"},
                 is_error=False)
    stats.update(tool_name="hydra_brute", tool_args={}, is_error=False)
    stats.update(tool_name="execute", tool_args={"cmd": "curl http://x"}, is_error=False)
    stats.update(tool_name="run_playbook",
                 tool_args={"name": "lfi_exploit", "target": "x"}, is_error=False)
    assert stats.bruteforce_calls == 2  # hydra-in-cmd + hydra_brute cascade
    assert stats.playbooks_run == {"lfi_exploit"}


# --- V1: end-to-end ReasoningBlock round-trip --------------------------------


def test_loop_round_trips_reasoning_content(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """Mock LLM returns reasoning + tool_call on turn 1, reasoning + text +
    end_turn on turn 2. Verify:
    - The 2nd llm.complete call's messages include the assistant message
      from turn 1
    - That assistant message contains the ReasoningBlock as a content block
    - loop.run() returns 'done' (not 'planning\\ndone' — ReasoningBlock
      is excluded from final_text by the TextBlock isinstance filter)
    """
    from hellhound.agent.loop import AgentLoop
    from hellhound.audit import AuditLog
    from hellhound.config import Scope
    from hellhound.guards import CostGuard, ScopeGuard
    from hellhound.llm import (
        Response,
        TextBlock,
        ToolUseBlock,
        Usage,
    )
    from hellhound.llm.base import ReasoningBlock
    from hellhound.vault import Vault

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )

    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [
        Response(
            content=[
                ReasoningBlock(text="planning"),
                ToolUseBlock(id="t1", name="execute", input={"cmd": "id"}),
            ],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[
                ReasoningBlock(text="finishing up"),
                TextBlock(text="done"),
            ],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]

    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=sandbox_mock,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
    )
    final_text = loop.run("recon 1.2.3.4")

    # Final text excludes the reasoning blocks — only "done" survives.
    assert final_text == "done"

    # Inspect the messages sent to the SECOND llm.complete call: the
    # assistant message from turn 1 must include a ReasoningBlock.
    second_call_messages = llm_mock.complete.call_args_list[1].kwargs["messages"]
    assistant_msgs = [m for m in second_call_messages if m.role == "assistant"]
    assert len(assistant_msgs) == 1
    assert any(isinstance(b, ReasoningBlock) for b in assistant_msgs[0].content)
    reasoning_blocks = [
        b for b in assistant_msgs[0].content if isinstance(b, ReasoningBlock)
    ]
    assert reasoning_blocks[0].text == "planning"


# --- V2: AgentLoop on_event callback ---------------------------------------


def test_agent_loop_calls_on_event_when_provided(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """When on_event is set, the loop pushes events at lifecycle and
    dispatch points: step.start, tool.call, tool.result, budget.spent,
    session.end."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )

    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [
        Response(
            content=[ToolUseBlock(id="t1", name="execute", input={"cmd": "id"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[TextBlock(text="done")], stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=sandbox_mock,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
        on_event=received.append,
    )
    loop.run("recon 1.2.3.4")

    types_seen = [e["type"] for e in received]
    # Lifecycle + dispatch coverage required.
    assert "step.start" in types_seen
    assert "tool.call" in types_seen
    assert "tool.result" in types_seen
    assert "budget.spent" in types_seen
    assert "session.end" in types_seen

    # Order invariant: at least one tool.call appears before its tool.result.
    first_call_idx = types_seen.index("tool.call")
    first_result_idx = types_seen.index("tool.result")
    assert first_call_idx < first_result_idx

    # Each event has step number.
    for e in received:
        if e["type"] != "session.end":
            assert "step" in e


def test_agent_loop_emits_vault_note_written_on_write(tmp_vault: Path) -> None:
    """A successful write_note emits vault.note_written (with the path/kind)
    so the /vault page can live-refresh its tree during a run."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [
        Response(
            content=[ToolUseBlock(
                id="t1", name="write_note",
                input={"path": "notes/live.md", "kind": "raw", "body": "hi"},
            )],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[TextBlock(text="done")], stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
        on_event=received.append,
    )
    loop.run("note something")

    writes = [e for e in received if e["type"] == "vault.note_written"]
    assert len(writes) == 1
    assert writes[0]["path"] == "notes/live.md"
    assert writes[0]["kind"] == "raw"


def test_agent_loop_unchanged_when_on_event_is_none(
    monkeypatch: pytest.MonkeyPatch, tmp_vault: Path
) -> None:
    """When on_event=None (default), the loop must behave exactly like V1.

    Regression-locks the V1 contract: callers that don't opt into the new
    callback see no behavior change.
    """
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )

    llm_mock = MagicMock()
    llm_mock.complete.side_effect = [
        Response(
            content=[ToolUseBlock(id="t1", name="execute", input={"cmd": "id"})],
            stop_reason="tool_use",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[TextBlock(text="done")], stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]

    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=sandbox_mock,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=30,
        # on_event omitted — default None
    )
    final_text = loop.run("recon 1.2.3.4")

    assert final_text == "done"
    # The LLM mock was called exactly twice (V1 contract).
    assert llm_mock.complete.call_count == 2


def test_agent_loop_emits_llm_start_and_llm_end_around_each_call(
    tmp_vault: Path,
) -> None:
    """The dashboard spinner needs llm.start before each provider.complete()
    and llm.end after — for both success and error paths."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[TextBlock(text="done")], stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    loop.run("recon 1.2.3.4")

    types_seen = [e["type"] for e in received]
    assert "llm.start" in types_seen
    assert "llm.end" in types_seen
    # llm.start precedes the budget.spent for the same step (which is
    # recorded post-call) — sanity check on ordering.
    start_idx = types_seen.index("llm.start")
    end_idx = types_seen.index("llm.end")
    assert start_idx < end_idx


def test_agent_loop_emits_llm_end_even_when_provider_raises(
    tmp_vault: Path,
) -> None:
    """If provider.complete() raises, the spinner must still stop. The loop
    emits llm.end on the error path before returning the error string."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.side_effect = RuntimeError("network down")

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    final = loop.run("recon 1.2.3.4")

    assert "LLM error" in final
    types_seen = [e["type"] for e in received]
    assert "llm.start" in types_seen
    assert "llm.end" in types_seen


def test_agent_loop_emits_reasoning_event_for_each_reasoning_block(
    tmp_vault: Path,
) -> None:
    """When the LLM response contains ReasoningBlocks (Claude thinking,
    Kimi reasoning_content), the loop emits a reasoning event so the
    consumer can render them in the feed with ◇ glyph."""
    from hellhound.llm.base import ReasoningBlock

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[
            ReasoningBlock(text="Plan: enumerate auth endpoints first."),
            TextBlock(text="done"),
        ],
        stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    loop.run("recon 1.2.3.4")

    reasoning_events = [e for e in received if e["type"] == "reasoning"]
    assert len(reasoning_events) == 1
    assert "enumerate auth endpoints" in reasoning_events[0]["text"]


def test_agent_loop_skips_empty_reasoning_blocks(tmp_vault: Path) -> None:
    """Whitespace-only reasoning text is not emitted (no useful content)."""
    from hellhound.llm.base import ReasoningBlock

    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[
            ReasoningBlock(text="   \n  "),
            TextBlock(text="done"),
        ],
        stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )

    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    loop.run("recon 1.2.3.4")

    reasoning_events = [e for e in received if e["type"] == "reasoning"]
    assert reasoning_events == []


# --- continue_with (post-run chat REPL) -------------------------------


def test_continue_with_before_run_raises_runtime_error(tmp_vault: Path) -> None:
    """continue_with depends on state set by run() — calling it earlier
    is a usage bug, not a recoverable state. Surface it loudly."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    loop = AgentLoop(
        llm=MagicMock(), model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
    )
    with pytest.raises(RuntimeError, match="continue_with called before run"):
        loop.continue_with("more please", extra_steps=2, extra_budget=1.0)


def test_continue_with_appends_user_message_to_existing_conversation(
    tmp_vault: Path,
) -> None:
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    # First run() ends after 1 step. continue_with adds a user message
    # then runs again — second mock response also ends.
    llm_mock.complete.side_effect = [
        Response(
            content=[TextBlock(text="initial done")], stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
        Response(
            content=[TextBlock(text="follow-up done")], stop_reason="end_turn",
            usage=Usage(input_tokens=12, output_tokens=6,
                        cached_input_tokens=0, cache_write_input_tokens=0),
        ),
    ]
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
    )
    loop.run("first message")
    msg_count_before = len(loop.messages)

    final = loop.continue_with("follow-up", extra_steps=2, extra_budget=1.0)

    assert "follow-up done" in final
    # The follow-up user message + the second assistant response are now in msgs
    assert len(loop.messages) > msg_count_before
    # The user message text appears verbatim
    user_msgs = [m for m in loop.messages if m.role == "user"]
    last_user_text = "".join(
        b.text for b in user_msgs[-1].content if isinstance(b, TextBlock)
    )
    assert "follow-up" in last_user_text


def test_continue_with_raises_budget_and_max_steps(tmp_vault: Path) -> None:
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[TextBlock(text="done")], stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=5.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
    )
    loop.run("first")

    loop.continue_with("more", extra_steps=10, extra_budget=2.5)
    assert loop.max_steps == 15  # original 5 + extra 10
    assert loop.cost_guard.budget_usd == pytest.approx(7.5)


def test_loop_emits_session_error_on_llm_failure(tmp_vault: Path) -> None:
    """When provider.complete() raises, the loop must emit a session.error
    event so the TUI can show an ErrorModal — without it, the UI just
    silently freezes on the last step.start (real bug observed during
    smoke against kimi-code 403)."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.side_effect = RuntimeError("403 Forbidden")
    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    loop.run("recon")
    types_seen = [e["type"] for e in received]
    assert "session.error" in types_seen
    err_evt = next(e for e in received if e["type"] == "session.error")
    assert "403 Forbidden" in err_evt["error"]


def test_loop_emits_session_end_on_budget_pre_call(tmp_vault: Path) -> None:
    """Pre-call budget gate must emit session.end so the TUI knows the
    run is done. stop_reason='budget_pre_call' lets chat mode offer a
    raise via continue_with."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    received: list[dict[str, Any]] = []
    # Budget so tiny the pre-call gate trips on the very first iteration.
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=0.000001, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
        on_event=received.append,
    )
    # Force the pre-call estimate to be high enough to trip the gate
    loop._last_input_tokens = 1_000_000
    loop.run("recon")
    end_events = [e for e in received if e["type"] == "session.end"]
    assert len(end_events) == 1
    assert end_events[0]["stop_reason"] == "budget_pre_call"
    # LLM was never called
    llm_mock.complete.assert_not_called()


def test_loop_emits_session_end_on_max_steps(tmp_vault: Path) -> None:
    """Loop reaches max_steps without end_turn — emit session.end with
    stop_reason='max_steps' so chat mode can offer to extend."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    sandbox_mock = MagicMock()
    sandbox_mock.execute.return_value = MagicMock(
        exit_code=0, stdout="ok", stderr="", truncated=False,
    )
    # Every LLM response asks for a tool call → loop never reaches end_turn.
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[ToolUseBlock(id="t1", name="execute", input={"cmd": "id"})],
        stop_reason="tool_use",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    received: list[dict[str, Any]] = []
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=sandbox_mock,
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=100.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=2,
        on_event=received.append,
    )
    loop.run("recon")
    end_events = [e for e in received if e["type"] == "session.end"]
    assert len(end_events) == 1
    assert end_events[0]["stop_reason"] == "max_steps"


def test_continue_with_preserves_stats_across_resumption(tmp_vault: Path) -> None:
    """Stats must not reset on continue_with — the checkpoint counter
    needs to reflect the WHOLE engagement, not just the resumed chunk."""
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")
    llm_mock = MagicMock()
    llm_mock.complete.return_value = Response(
        content=[TextBlock(text="done")], stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5,
                    cached_input_tokens=0, cache_write_input_tokens=0),
    )
    loop = AgentLoop(
        llm=llm_mock, model="claude-sonnet-4-6", vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=audit, system_prompt="sys", max_steps=5,
    )
    loop.run("first")
    # Fake a finding written during the first run
    assert loop._stats is not None
    loop._stats.findings_written = 2
    loop.continue_with("more", extra_steps=2, extra_budget=1.0)
    # _stats survives — the 2 findings counted in the first run are still there
    assert loop._stats.findings_written == 2


def test_agent_loop_sees_registered_engine_steps_in_tool_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When an engine-step is registered, AgentLoop must include it in the
    tool list it passes to the LLM client. Regression for Task 5 review:
    loop.py was reading the static TOOL_SCHEMAS constant instead of calling
    tool_schemas(), so registered steps were invisible to the LLM."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    from hellhound.agent.engine_steps import register_step
    from hellhound.agent.engine_steps._context import StepContext
    from hellhound.agent.engine_steps._result import StepResult

    @register_step(name="probe_loop_visibility", description="x", input_schema={"type": "object"})
    def _probe(ctx: StepContext) -> StepResult:
        return StepResult(passed=False)

    from hellhound.agent.tools import tool_schemas
    names = [s.name for s in tool_schemas()]
    assert "probe_loop_visibility" in names


# --- Cross-engagement memory: Sprint C Task 7 ---

def test_agent_loop_calls_summarizer_at_session_end(
    tmp_vault: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When the agent loop terminates on end_turn, summarize_engagement_to_draft
    is invoked with the engagement root + vault + llm."""
    captured: dict[str, Any] = {}

    def fake_summarize(*, eng_root: Path, vault: Any, llm: Any) -> Path | None:
        captured["eng_root"] = eng_root
        captured["vault_root"] = vault.root
        captured["llm"] = llm
        return None

    monkeypatch.setattr(
        "hellhound.agent.loop.summarize_engagement_to_draft", fake_summarize,
    )

    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    loop.run(initial_user_message="hello")

    # tmp_vault parent is the engagement root
    assert captured["eng_root"] == tmp_vault.parent
    assert captured["vault_root"] == tmp_vault.resolve()
    assert captured["llm"] is fake_llm


# --- MAX-4: planner (phase-0 attack tree) ---


def test_planner_injects_attack_tree_when_enabled(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """With enable_planning_pass, the first LLM call is the planner; its tree is
    folded into the opening user message before the loop's first real turn."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="# Phase 1 — Recon\n- nmap full")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, enable_planning_pass=True)
    loop.run(initial_user_message="pwn acme.com")

    # planner consumed call 1, the loop's first turn consumed call 2
    assert fake_llm.complete.call_count == 2
    opening = loop.messages[0]
    assert opening.role == "user"
    texts = [b.text for b in opening.content if isinstance(b, TextBlock)]
    assert any("ATTACK PLAN" in t for t in texts)
    assert any("Phase 1" in t for t in texts)


def test_planner_skipped_when_disabled(tmp_vault: Path, tmp_path: Path) -> None:
    """Default (disabled): no planner call, no plan block in the opening message."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    loop.run(initial_user_message="pwn acme.com")

    assert fake_llm.complete.call_count == 1
    texts = [b.text for b in loop.messages[0].content if isinstance(b, TextBlock)]
    assert not any("ATTACK PLAN" in t for t in texts)


# --- MAX-4: failure reasoner (inline reasoning on informative failures) ---


def test_failure_reasoner_reasons_once_per_dead_end(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """When enabled, an informative failure yields an inline observation; the
    SAME (intent, target) is not re-reasoned (one LLM call, then deduped)."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="creds likely wrong; pivot to kerberoast")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, enable_failure_reasoner=True)
    loop._last_input_tokens = 100  # normally seeded by run()

    obs = loop._maybe_reason_failure(
        "hydra_brute", {"service": "ssh", "target": "10.0.0.1"}, "ALL passwords FAILED"
    )
    assert obs is not None and "FAILURE REASONER" in obs and "kerberoast" in obs
    assert fake_llm.complete.call_count == 1

    # Second identical dead-end: deduped, no second LLM call.
    again = loop._maybe_reason_failure(
        "hydra_brute", {"service": "ssh", "target": "10.0.0.1"}, "ALL passwords FAILED"
    )
    assert again is None
    assert fake_llm.complete.call_count == 1


def test_failure_reasoner_off_by_default(tmp_vault: Path, tmp_path: Path) -> None:
    """Default (disabled): the reasoner never calls the LLM even on a clear
    informative failure."""
    fake_llm = _llm_returns()  # no scripted responses — must not be called
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)
    loop._last_input_tokens = 100

    assert loop._maybe_reason_failure(
        "hydra_brute", {"service": "ssh", "target": "10.0.0.1"}, "ALL passwords FAILED"
    ) is None
    fake_llm.complete.assert_not_called()


# --- refusal recovery (htb_mode) ---


def _htb_guard() -> ScopeGuard:
    return ScopeGuard(Scope(domains=[], ips=["10.129.17.19/32"], excluded=[], htb_mode=True))


def test_refusal_recovery_retries_in_htb_mode(tmp_vault: Path, tmp_path: Path) -> None:
    """On an authorized lab box, an Opus refusal is recovered: a reinforcing
    nudge is injected and the loop retries instead of ending — the reactorwatch
    SSH-spray balk."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="I can't help with that.")],
            stop_reason="refusal",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
        Response(
            content=[TextBlock(text="continuing — done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, scope_guard=_htb_guard())
    final = loop.run(initial_user_message="pwn it")

    assert fake_llm.complete.call_count == 2  # refusal retried, then end_turn
    assert "done" in final
    assert any(
        isinstance(b, TextBlock) and "AUTHORIZED-LAB OVERRIDE" in b.text
        for m in loop.messages
        for b in m.content
    )


def test_refusal_recovery_is_capped(tmp_vault: Path, tmp_path: Path) -> None:
    """Persistent refusals still terminate after the cap — no infinite loop."""
    fake = MagicMock(spec=LLMClient)
    fake.complete.side_effect = lambda *a, **kw: Response(
        content=[TextBlock(text="no")],
        stop_reason="refusal",
        usage=Usage(input_tokens=10, output_tokens=5),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake, scope_guard=_htb_guard())
    loop.run(initial_user_message="pwn it")
    # 1 initial + 2 retries (cap) = 3 calls, then terminates
    assert fake.complete.call_count == 3


def test_refusal_not_recovered_in_production(tmp_vault: Path, tmp_path: Path) -> None:
    """Non-htb (production): a refusal ends the run immediately — no override."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="I won't do that")],
            stop_reason="refusal",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm)  # default scope: no htb_mode
    loop.run(initial_user_message="audit")
    assert fake_llm.complete.call_count == 1


def test_planner_never_raises_on_cost_guard_error(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A cost-guard error (e.g. unknown-model price lookup) in the planner must
    not break run()'s never-raise contract — the run proceeds unplanned."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="done")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    bad_guard = MagicMock()
    # Raise on the planner's gate, then allow the main loop's gate through.
    bad_guard.will_exceed.side_effect = [KeyError("unknown model"), False, False]
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        enable_planning_pass=True, cost_guard=bad_guard,
    )
    final = loop.run(initial_user_message="pwn acme.com")  # must NOT raise
    assert "done" in final
    assert fake_llm.complete.call_count == 1  # planner skipped, main turn ran


def test_failure_reasoner_feeds_vault_state_to_reasoner(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """The reasoner is handed the vault's known state (open service notes) as
    ground truth, so it won't call a known-open service a dead end — the fix for
    the field-test misdiagnosis where one failed probe declared SMB filtered."""
    fake_llm = _llm_returns(
        Response(
            content=[TextBlock(text="ok")],
            stop_reason="end_turn",
            usage=Usage(input_tokens=10, output_tokens=5),
        ),
    )
    loop = _make_loop(tmp_vault, tmp_path, fake_llm, enable_failure_reasoner=True)
    loop._last_input_tokens = 100
    # Record a known-open SMB service in the vault.
    (tmp_vault / "services" / "10.0.0.1-445.md").write_text(
        "---\nhost: 10.0.0.1\nport: 445\n---\nSMB (Samba) open\n"
    )

    loop._maybe_reason_failure(
        "hydra_brute", {"service": "smb", "target": "10.0.0.1"}, "ALL passwords FAILED"
    )

    user_text = fake_llm.complete.call_args.kwargs["messages"][0].content[0].text
    assert "10.0.0.1-445" in user_text  # vault known-state reached the reasoner


def test_failure_reasoner_never_raises_on_cost_guard_error(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A cost-guard error during the reasoner's budget gate is swallowed
    (returns None, no LLM call) — the loop's never-raise contract holds."""
    fake_llm = _llm_returns()  # must not be called
    bad_guard = MagicMock()
    bad_guard.will_exceed.side_effect = KeyError("unknown model")
    loop = _make_loop(
        tmp_vault, tmp_path, fake_llm,
        enable_failure_reasoner=True, cost_guard=bad_guard,
    )
    loop._last_input_tokens = 100

    assert loop._maybe_reason_failure(
        "hydra_brute", {"service": "ssh", "target": "10.0.0.1"}, "ALL passwords FAILED"
    ) is None
    fake_llm.complete.assert_not_called()
