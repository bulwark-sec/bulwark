"""Unit tests for ssti_engine_id_cascade engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.ssti_engine_id_cascade import (
    _method_arithmetic_probe,
    _method_engine_marker,
    _method_string_multiply,
    step_ssti_engine_id_cascade,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx


def _make_ctx(http_response: str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", {"target": "http://10.0.0.1/render?msg=", "vector": "msg"})
    return make_step_ctx(http_response, **overrides)


# ---------------------------------------------------------------------------
# arithmetic_probe
# ---------------------------------------------------------------------------

def test_arithmetic_probe_positive_when_49_present_and_payload_not_echoed() -> None:
    body = "Hello HHabc49HHabc world"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_arithmetic_probe(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is not None
    assert attempt.succeeded
    # First probe family is {{7*7}} → engine=jinja2 first candidate.
    assert attempt.engine == "jinja2"


def test_arithmetic_probe_negative_when_payload_echoed_verbatim() -> None:
    # Server reflected the payload literally — no evaluation.
    body = "you said: HHabc{{7*7}}HHabc"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_arithmetic_probe(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is None


def test_arithmetic_probe_negative_when_no_marker_anywhere() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\n<html>nothing here</html>")
    attempt = _method_arithmetic_probe(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# string_multiply
# ---------------------------------------------------------------------------

def test_string_multiply_positive_when_seven_sevens_present() -> None:
    body = "result: 7777777"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_string_multiply(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is not None
    assert attempt.engine == "jinja2"
    assert attempt.severity == 8.0


def test_string_multiply_negative_when_payload_echoed() -> None:
    body = 'you sent: {{ "7"*7 }}'
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_string_multiply(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# engine_marker (Twig signature)
# ---------------------------------------------------------------------------

def test_engine_marker_positive_for_twig() -> None:
    body = "object: Twig_Template_a1b2c3"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_engine_marker(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is not None
    assert attempt.engine == "twig"


def test_engine_marker_negative_when_no_signature() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\nrendered ok")
    attempt = _method_engine_marker(
        ctx, target="http://10.0.0.1/render?msg=", vector="msg",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_writes_finding_on_first_positive() -> None:
    body = "Hello HHabc49HHabc world"
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-051"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}", vault=vault)
    result = step_ssti_engine_id_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-051"
    assert vault.write_note.called
    finding_arg = vault.write_note.call_args.kwargs.get("model")
    assert isinstance(finding_arg, Finding)
    assert finding_arg.cwe == "CWE-94"
    assert finding_arg.status == "confirmed"


def test_orchestrator_returns_failure_summary_when_all_methods_negative() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 404\n\n")
    result = step_ssti_engine_id_cascade(ctx)
    assert not result.passed
    assert "all 3 SSTI" in (result.message or "")


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx(http_response="", args={})
    result = step_ssti_engine_id_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")
