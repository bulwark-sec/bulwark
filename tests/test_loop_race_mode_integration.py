"""Integration tests for the race-to-flag hook in AgentLoop.

The state machine is exhaustively unit-tested in test_race_policy.py;
these tests focus on the loop's responsibility: inject one reminder
per phase transition into the user-message stream, emit the matching
race.phase event, and stay a no-op when ``race_policy`` is None.
"""
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.loop import AgentLoop
from hellhound.agent.race_policy import (
    PHASE_PIVOT,
    PHASE_RECON,
    RacePolicy,
)
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import CostGuard, ScopeGuard
from hellhound.llm import LLMClient, Message, Response, TextBlock, Usage
from hellhound.vault import Vault
from hellhound.vault.schema import (
    Finding,
    ObservationEvidence,
    serialize_note,
)


def _seed_high_finding(vault_dir: Path) -> None:
    f = Finding(
        id="F-001",
        title="HIGH severity lead",
        host="10.10.10.10", port=80,
        cvss=8.0, status="candidate",
        evidence=[ObservationEvidence(text="seed")],
    )
    (vault_dir / "findings").mkdir(exist_ok=True)
    (vault_dir / "findings" / "F-001.md").write_text(serialize_note(f, "body"))


def _make_loop(
    tmp_vault: Path,
    tmp_path: Path,
    *,
    main_llm: MagicMock,
    race_policy: RacePolicy | None = None,
) -> AgentLoop:
    return AgentLoop(
        llm=main_llm,
        model="claude-sonnet-4-6",
        vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        system_prompt="you are hellhound",
        max_steps=3,
        chain_reasoner_enabled=False,  # keep this test focused on race
        race_policy=race_policy,
    )


def _end_turn_llm() -> MagicMock:
    fake = MagicMock(spec=LLMClient)
    fake.complete.return_value = Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=5, output_tokens=2),
    )
    return fake


# --- No-op when policy absent ------------------------------------------


def test_no_reminder_injected_when_race_policy_is_none(
    tmp_vault: Path, tmp_path: Path
) -> None:
    llm = _end_turn_llm()
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=None)
    loop.run(initial_user_message="hi")
    # The only user-role message must be the initial user message.
    user_msgs = [m for m in loop.messages if m.role == "user"]
    assert len(user_msgs) == 1
    assert "race-to-flag" not in user_msgs[0].content[0].text.lower()  # type: ignore[union-attr]


# --- Recon reminder on first turn --------------------------------------


def test_recon_reminder_injected_on_first_iteration(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """A fresh race-mode run lands in RECON; the reminder must precede
    the first LLM call so the model sees it from the very first turn."""
    llm = _end_turn_llm()
    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop.run(initial_user_message="probe acme.com")

    # The LLM saw a messages list whose user blocks include the reminder.
    call_args = llm.complete.call_args
    messages: list[Message] = call_args.kwargs["messages"]
    user_text = "\n".join(
        b.text
        for m in messages if m.role == "user"
        for b in m.content if hasattr(b, "text")
    )
    assert "race-to-flag" in user_text.lower()
    assert "recon" in user_text.lower()


# --- Pivot reminder when HIGH finding seeded ---------------------------


def test_pivot_reminder_fires_when_high_finding_is_present(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """Seed a HIGH finding before run() → policy sees it on first iteration
    and announces PIVOT instead of RECON."""
    _seed_high_finding(tmp_vault)
    llm = _end_turn_llm()
    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop.run(initial_user_message="go")

    messages: list[Message] = llm.complete.call_args.kwargs["messages"]
    user_text = "\n".join(
        b.text
        for m in messages if m.role == "user"
        for b in m.content if hasattr(b, "text")
    )
    assert "pivot" in user_text.lower()


# --- One reminder per phase, not per iteration -------------------------


def test_reminder_injected_only_once_per_phase(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """Three iterations of RECON → exactly one [RACE-TO-FLAG · RECON] msg
    in the final conversation. Otherwise we'd spam the model."""
    llm = MagicMock(spec=LLMClient)
    # tool-use, tool-use, end_turn → 3 LLM calls
    responses = [
        Response(content=[TextBlock(text="thinking")], stop_reason="end_turn",
                 usage=Usage(input_tokens=5, output_tokens=2)),
    ]
    # Make every call return end_turn so loop terminates after 1 iter.
    # But we need 2+ iterations to exercise "stays in same phase". Use a
    # response sequence that keeps the loop turning briefly via pause_turn.
    pause_resp = Response(
        content=[TextBlock(text="pause")],
        stop_reason="pause_turn",
        usage=Usage(input_tokens=5, output_tokens=2),
    )
    end_resp = Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=5, output_tokens=2),
    )
    responses = [pause_resp, pause_resp, end_resp]
    it = iter(responses)
    llm.complete.side_effect = lambda *a, **kw: next(it)

    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop.run(initial_user_message="ping")

    # Count race reminders in the user-role messages.
    race_msgs = [
        b.text
        for m in loop.messages if m.role == "user"
        for b in m.content if hasattr(b, "text") and "race-to-flag" in
        b.text.lower()
    ]
    assert len(race_msgs) == 1
    assert "recon" in race_msgs[0].lower()


# --- Audit + on_event signal --------------------------------------------


def test_phase_transition_recorded_in_audit_log(
    tmp_vault: Path, tmp_path: Path
) -> None:
    llm = _end_turn_llm()
    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop.run(initial_user_message="hi")

    log_lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    transitions = [line for line in log_lines if "race.phase_transition" in line]
    assert len(transitions) == 1
    assert "recon" in transitions[0]


def test_race_phase_event_emitted_via_on_event(
    tmp_vault: Path, tmp_path: Path
) -> None:
    events: list[dict[str, Any]] = []
    llm = _end_turn_llm()
    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop.on_event = events.append
    loop.run(initial_user_message="hi")

    race_events = [e for e in events if e.get("type") == "race.phase"]
    assert len(race_events) == 1
    assert race_events[0]["phase"] == PHASE_RECON
    assert race_events[0]["time_remaining_s"] > 0


# --- Direct method test: phase change re-injects -----------------------


def test_manual_phase_change_then_inject_emits_second_reminder(
    tmp_vault: Path, tmp_path: Path
) -> None:
    """If the vault changes between iterations (e.g., a HIGH finding lands),
    the next call to _maybe_inject_race_reminder must announce PIVOT."""
    llm = _end_turn_llm()
    policy = RacePolicy(total_seconds=300.0, start_monotonic=time.monotonic())
    loop = _make_loop(tmp_vault, tmp_path, main_llm=llm, race_policy=policy)
    loop._stats = None  # not needed for this direct test
    loop.step = 0

    # First call: RECON announced.
    loop._maybe_inject_race_reminder()
    assert any(
        hasattr(b, "text") and "recon" in b.text.lower()
        for m in loop.messages for b in m.content
    )

    # Promote vault state to HIGH finding → next phase is PIVOT.
    _seed_high_finding(tmp_vault)
    loop._maybe_inject_race_reminder()

    user_blocks = [
        b for m in loop.messages if m.role == "user"
        for b in m.content if hasattr(b, "text")
    ]
    text_all = "\n".join(b.text for b in user_blocks)
    assert "recon" in text_all.lower()
    assert "pivot" in text_all.lower()
    assert policy.current_phase(loop.vault) == PHASE_PIVOT
