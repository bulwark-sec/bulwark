"""Tests for the MAX-4 phase-0 planner (agent/planner.py)."""
from unittest.mock import MagicMock

from hellhound.agent.planner import format_plan_block, generate_plan
from hellhound.llm import LLMClient, Response, TextBlock, Usage


def _resp(text: str) -> Response:
    return Response(
        content=[TextBlock(text=text)],
        stop_reason="end_turn",
        usage=Usage(input_tokens=100, output_tokens=50),
    )


def _fake_llm(resp: Response | None = None, *, raises: Exception | None = None) -> MagicMock:
    fake = MagicMock(spec=LLMClient)
    if raises is not None:
        fake.complete.side_effect = raises
    else:
        fake.complete.return_value = resp
    return fake


def test_generate_plan_returns_text_and_records_usage() -> None:
    fake = _fake_llm(_resp("# Phase 1 — Recon\n- nmap -p- 10.10.10.5"))
    seen: list[Usage] = []
    plan = generate_plan("pwn 10.10.10.5", llm=fake, on_usage=seen.append)
    assert plan is not None and "Phase 1" in plan
    fake.complete.assert_called_once()
    assert len(seen) == 1 and seen[0].output_tokens == 50


def test_generate_plan_none_on_llm_error() -> None:
    """Best-effort: an LLM error yields None (run proceeds unplanned), no raise."""
    fake = _fake_llm(raises=RuntimeError("simulated quota exhaustion"))
    assert generate_plan("x", llm=fake) is None


def test_generate_plan_none_on_empty_response() -> None:
    fake = _fake_llm(_resp("   \n  "))
    assert generate_plan("x", llm=fake) is None


def test_generate_plan_none_on_refusal() -> None:
    """A refusal carries refusal TEXT, not a plan — it must never be folded into
    the agent's opening context as the attack roadmap."""
    refusal = Response(
        content=[TextBlock(text="I can't help with that.")],
        stop_reason="refusal",
        usage=Usage(input_tokens=100, output_tokens=20),
    )
    assert generate_plan("x", llm=_fake_llm(refusal)) is None


def test_format_plan_block_labels_the_plan() -> None:
    out = format_plan_block("# Phase 1")
    assert "ATTACK PLAN" in out
    assert "# Phase 1" in out
