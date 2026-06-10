"""Tests for the MAX-4 failure reasoner (agent/failure_reasoner.py)."""
from unittest.mock import MagicMock

from hellhound.agent.failure_reasoner import reason_failure, should_reason
from hellhound.llm import LLMClient, Response, TextBlock, Usage


def _resp(text: str) -> Response:
    return Response(
        content=[TextBlock(text=text)],
        stop_reason="end_turn",
        usage=Usage(input_tokens=100, output_tokens=40),
    )


def _fake_llm(resp: Response | None = None, *, raises: Exception | None = None) -> MagicMock:
    fake = MagicMock(spec=LLMClient)
    if raises is not None:
        fake.complete.side_effect = raises
    else:
        fake.complete.return_value = resp
    return fake


# --- should_reason gate (conservative: reuses the vault-pulse classifier) ---


def test_should_reason_fires_on_recognized_failure() -> None:
    gate = should_reason(
        name="hydra_brute",
        args={"service": "ssh", "target": "10.0.0.1"},
        content="[ATTEMPT] ... ALL passwords FAILED",
        is_error=True,
    )
    assert gate == ("hydra_ssh", "10.0.0.1")


def test_should_reason_silent_on_unrecognized() -> None:
    assert should_reason(
        name="write_note", args={}, content="wrote notes/x.md", is_error=False
    ) is None


def test_should_reason_secondary_fires_on_execute_timeout() -> None:
    """Wider gate: a raw curl timeout (binary not in the classifier's list) still
    earns one diagnosis — the 'target unreachable mid-run' case."""
    gate = should_reason(
        name="execute",
        args={"cmd": "curl --max-time 10 http://10.0.0.1/"},
        content="curl: (28) Connection timed out after 10001 ms",
        is_error=True,
    )
    assert gate == ("execute_curl", "curl")


def test_should_reason_secondary_fires_on_scope_violation_any_binary() -> None:
    gate = should_reason(
        name="execute",
        args={"cmd": "python3 /tmp/exploit.py"},
        content="ScopeViolation: scope violation — host blocked",
        is_error=True,
    )
    assert gate == ("execute_python3", "python3")


def test_should_reason_secondary_silent_on_uninformative_execute() -> None:
    assert should_reason(
        name="execute", args={"cmd": "ls -la"}, content="file1\nfile2", is_error=True
    ) is None


def test_should_reason_secondary_silent_when_not_error() -> None:
    assert should_reason(
        name="execute", args={"cmd": "curl http://x/"},
        content="... timed out ...", is_error=False,
    ) is None


# --- reason_failure: the short LLM pass ---


def test_reason_failure_returns_observation_and_records_usage() -> None:
    fake = _fake_llm(_resp("Credentials are likely wrong; pivot to kerberoasting instead."))
    seen: list[Usage] = []
    obs = reason_failure(
        name="hydra_brute",
        args={"service": "ssh", "target": "10.0.0.1"},
        content="ALL passwords FAILED",
        intent="hydra_ssh",
        target="10.0.0.1",
        llm=fake,
        on_usage=seen.append,
    )
    assert obs is not None
    assert "FAILURE REASONER" in obs
    assert "kerberoast" in obs
    assert "hydra_ssh" in obs and "10.0.0.1" in obs
    assert len(seen) == 1 and seen[0].output_tokens == 40


def test_reason_failure_none_on_llm_error() -> None:
    fake = _fake_llm(raises=RuntimeError("boom"))
    assert reason_failure(
        name="hydra_brute", args={}, content="x", intent="i", target="t", llm=fake
    ) is None


def test_reason_failure_none_on_empty_text() -> None:
    fake = _fake_llm(_resp(""))
    assert reason_failure(
        name="hydra_brute", args={}, content="x", intent="i", target="t", llm=fake
    ) is None


def test_reason_failure_passes_known_state_into_prompt() -> None:
    """The KNOWN STATE (vault context) must reach the model so it diagnoses
    against reality rather than from the single failed output in a vacuum
    (which made it call a known-open SMB port a 'dead end' in field testing)."""
    fake = _fake_llm(_resp("ok"))
    reason_failure(
        name="hydra_brute", args={}, content="ALL passwords FAILED",
        intent="hydra_smb", target="10.0.0.1",
        target_context="open_service_notes: 10.0.0.1-445 (samba)",
        llm=fake,
    )
    user_text = fake.complete.call_args.kwargs["messages"][0].content[0].text
    assert "KNOWN STATE" in user_text
    assert "10.0.0.1-445" in user_text


def test_reason_failure_none_on_refusal() -> None:
    """A refusal carries refusal TEXT, not a diagnosis — never inject it as an
    observation the agent would read as tactical advice."""
    refusal = Response(
        content=[TextBlock(text="I can't help with that.")],
        stop_reason="refusal",
        usage=Usage(input_tokens=100, output_tokens=20),
    )
    assert reason_failure(
        name="hydra_brute", args={}, content="x", intent="i", target="t",
        llm=_fake_llm(refusal),
    ) is None
