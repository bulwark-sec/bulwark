"""Tests for StepResult — the value object engine-steps return to dispatch."""
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import ObservationEvidence


def test_step_result_default_is_failed_with_empty_evidence() -> None:
    """A bare StepResult(passed=False) is the conventional 'no signal' return."""
    r = StepResult(passed=False)
    assert r.passed is False
    assert r.evidence == []
    assert r.message == ""
    assert r.finding_id is None
    assert r.next_hint is None


def test_step_result_with_evidence_and_finding() -> None:
    """A confirmed cascade attaches evidence + finding_id for the LLM."""
    ev = ObservationEvidence(text="OOB callback received within 4s")
    r = StepResult(
        passed=True,
        evidence=[ev],
        message="confirmed via OOB callback",
        finding_id="F-007",
        next_hint="proceed to RCE chain (target_shell)",
    )
    assert r.passed is True
    assert r.evidence == [ev]
    assert r.finding_id == "F-007"


def test_step_result_serializes_to_dict_for_tool_response() -> None:
    """Dispatch JSON-serializes StepResult; the dict shape is the LLM contract."""
    r = StepResult(passed=True, message="ok", finding_id="F-001")
    d = r.to_dict()
    assert d == {
        "passed": True,
        "evidence": [],
        "message": "ok",
        "finding_id": "F-001",
        "next_hint": None,
    }
