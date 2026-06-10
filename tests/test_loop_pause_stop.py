"""Tests for AgentLoop's pause / resume / stop control surface.

These flags are driven by the web API
(POST /api/engagements/{id}/{pause,resume,stop}). The loop checks them
at the TOP of each iteration only — never mid-LLM-call — so the worst-
case latency between a request_stop() call and the loop returning is
one full step (5-30s in production).
"""
import threading
import time
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.loop import AgentLoop
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import CostGuard, ScopeGuard
from hellhound.llm import LLMClient, Response, TextBlock, Usage
from hellhound.vault import Vault


def _make_loop(tmp_vault: Path, tmp_path: Path) -> AgentLoop:
    main_llm = MagicMock(spec=LLMClient)
    # The LLM end_turns immediately — we're not testing the dispatch
    # path here, only the top-of-loop control flags. With end_turn the
    # very first iteration would normally complete and return; our
    # stop/pause check happens BEFORE the LLM call so we can assert
    # behaviour without the LLM ever firing.
    main_llm.complete.return_value = Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=5, output_tokens=2),
    )
    return AgentLoop(
        llm=main_llm,
        model="claude-sonnet-4-6",
        vault=Vault(tmp_vault),
        sandbox=MagicMock(),
        scope_guard=ScopeGuard(Scope(domains=["acme.com"], ips=[], excluded=[])),
        cost_guard=CostGuard(budget_usd=10.0, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        system_prompt="you are hellhound",
        max_steps=5,
        chain_reasoner_enabled=False,
    )


# --- Default state -------------------------------------------------------


def test_loop_is_not_paused_on_construction(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    loop = _make_loop(tmp_vault, tmp_path)
    assert loop.is_paused is False
    assert loop.is_stop_requested is False


# --- Stop ----------------------------------------------------------------


def test_request_stop_returns_immediately_when_set_before_run(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    """When stop is requested BEFORE run() starts, the very first
    iteration check exits without ever calling the LLM."""
    loop = _make_loop(tmp_vault, tmp_path)
    loop.request_stop()

    result = loop.run("do something")

    assert result == "stopped by operator"
    # LLM never got called — the top-of-loop check fired first.
    assert loop.llm.complete.call_count == 0  # type: ignore[attr-defined]
    assert loop.is_stop_requested is True


def test_stop_emits_session_stopped_event(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    events: list[dict[str, object]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop.request_stop()

    loop.run("hi")

    stopped = [e for e in events if e.get("type") == "session.stopped"]
    assert len(stopped) == 1
    assert stopped[0].get("reason") == "operator_request"


def test_stop_writes_audit_entry(tmp_vault: Path, tmp_path: Path) -> None:
    loop = _make_loop(tmp_vault, tmp_path)
    loop.request_stop()

    loop.run("hi")

    log_lines = (tmp_path / "audit.jsonl").read_text().splitlines()
    stopped = [line for line in log_lines if '"session.stopped"' in line]
    assert len(stopped) == 1


# --- Pause / Resume ------------------------------------------------------


def _wait_for_event(
    events: list[dict[str, Any]], event_type: str, *, timeout: float = 1.0,
) -> bool:
    """Spin until an event of the given type lands in the events list, or
    until the deadline. Returns True if found, False on timeout.

    Polling on the event list is more reliable than polling on is_paused —
    is_paused flips True the moment request_pause() is called, before the
    worker thread has reached the iteration check. Tests that race
    against the loop's pause emit must wait for the EMIT, not the flag."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        if any(e.get("type") == event_type for e in events):
            return True
        time.sleep(0.01)
    return False


def test_request_pause_blocks_iteration_until_resume(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    """run() in a background thread, request_pause before starting,
    confirm the loop blocks (LLM not called yet), then resume and
    confirm it proceeds."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop.request_pause()

    runner = threading.Thread(target=loop.run, args=("hi",), daemon=True)
    runner.start()

    # Wait until the worker thread has actually emitted session.paused —
    # only then do we know it's parked in pause_event.wait().
    assert _wait_for_event(events, "session.paused"), "loop never paused"
    assert loop.llm.complete.call_count == 0  # type: ignore[attr-defined]

    # Resume → loop should fire LLM and finish quickly.
    loop.resume()
    runner.join(timeout=2.0)
    assert not runner.is_alive(), "loop did not finish after resume"
    assert loop.llm.complete.call_count >= 1  # type: ignore[attr-defined]


def test_stop_unblocks_a_paused_loop(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    """A paused loop must not hang forever — request_stop() also pings
    the pause event so the thread wakes and exits cleanly."""
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop.request_pause()
    runner = threading.Thread(target=loop.run, args=("hi",), daemon=True)
    runner.start()

    assert _wait_for_event(events, "session.paused"), "loop never paused"

    loop.request_stop()
    runner.join(timeout=2.0)
    assert not runner.is_alive(), "stop did not unblock paused loop"
    # LLM was never called — we paused before any step, then stopped.
    assert loop.llm.complete.call_count == 0  # type: ignore[attr-defined]


def test_pause_resume_emits_paired_events(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    events: list[dict[str, Any]] = []
    loop = _make_loop(tmp_vault, tmp_path)
    loop.on_event = events.append
    loop.request_pause()

    runner = threading.Thread(target=loop.run, args=("hi",), daemon=True)
    runner.start()
    assert _wait_for_event(events, "session.paused"), "loop never paused"
    loop.resume()
    runner.join(timeout=2.0)

    types = [e.get("type") for e in events]
    assert "session.paused" in types
    assert "session.resumed" in types
    # The paused event MUST come before the resumed event.
    assert types.index("session.paused") < types.index("session.resumed")


def test_resume_on_a_non_paused_loop_is_no_op(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    """resume() on a running (not paused) loop should not blow up."""
    loop = _make_loop(tmp_vault, tmp_path)
    # No pause requested; this should be safe.
    loop.resume()
    # And the loop still runs normally.
    result = loop.run("hi")
    assert "stopped" not in result.lower()
