"""Unit tests for xxe_oob_cascade engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.engine_steps.xxe_oob_cascade import (
    _method_blind_boolean,
    _method_external_file,
    _method_internal_entity,
    step_xxe_oob_cascade,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx


def _make_ctx(http_responses: list[str], **overrides: Any) -> StepContext:
    """ctx.http() returns each entry of http_responses in order."""
    overrides.setdefault(
        "args", {"target": "http://10.0.0.1/order", "vector": "order_xml"},
    )
    return make_step_ctx(http_responses, **overrides)


# ---------------------------------------------------------------------------
# external_file (highest impact, first in the orchestrator)
# ---------------------------------------------------------------------------

def test_external_file_positive_when_etc_passwd_returned() -> None:
    body = "root:x:0:0:root:/root:/bin/bash\n"
    ctx = _make_ctx([f"HTTP/1.1 200 OK\n\n{body}"])
    attempt = _method_external_file(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.severity == 9.4


def test_external_file_negative_when_no_passwd_marker() -> None:
    ctx = _make_ctx(["HTTP/1.1 400 Bad Request\n\nentities disabled"])
    attempt = _method_external_file(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# internal_entity
# ---------------------------------------------------------------------------

def test_internal_entity_positive_when_marker_echoes() -> None:
    body = '{"name":"HH-XXE-MARKER"}'
    ctx = _make_ctx([f"HTTP/1.1 200 OK\n\n{body}"])
    attempt = _method_internal_entity(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.severity == 5.4


def test_internal_entity_negative_when_marker_absent() -> None:
    ctx = _make_ctx(["HTTP/1.1 200 OK\n\n{}"])
    attempt = _method_internal_entity(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# blind_boolean
# ---------------------------------------------------------------------------

def test_blind_boolean_positive_on_status_diff() -> None:
    # baseline → 200, probe (malformed DTD) → 500
    ctx = _make_ctx([
        "HTTP/1.1 200 OK\n\n{\"name\":\"baseline\"}",
        "HTTP/1.1 500 Internal Server Error\n\n<html>parser error</html>",
    ])
    attempt = _method_blind_boolean(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is not None
    assert attempt.succeeded


def test_blind_boolean_positive_on_body_size_blowup() -> None:
    # Same status, probe 2KB larger AND carrying a DTD parse-error signature.
    ctx = _make_ctx([
        "HTTP/1.1 200 OK\n\nok",
        "HTTP/1.1 200 OK\n\nXML parsing error: undefined entity\n" + ("X" * 2000),
    ])
    attempt = _method_blind_boolean(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is not None
    assert attempt.succeeded


def test_blind_boolean_negative_without_parse_signature() -> None:
    """A status/body diff with NO XML/DTD parse-error language must NOT confirm
    — the benign 5xx / load-balancer false positive the guard kills."""
    ctx = _make_ctx([
        "HTTP/1.1 200 OK\n\nok",
        "HTTP/1.1 500 Internal Server Error\n\n" + ("X" * 2000),
    ])
    attempt = _method_blind_boolean(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is None


def test_blind_boolean_negative_on_identical_responses() -> None:
    # Same status + body length → no signal.
    same = "HTTP/1.1 200 OK\n\n{\"ok\":true}"
    ctx = _make_ctx([same, same])
    attempt = _method_blind_boolean(
        ctx, target="http://10.0.0.1/order", vector="order_xml",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_writes_finding_on_first_positive() -> None:
    body = "root:x:0:0:root:/root:/bin/bash\n"
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-099"
    ctx = _make_ctx([f"HTTP/1.1 200 OK\n\n{body}"], vault=vault)
    result = step_xxe_oob_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-099"
    assert vault.write_note.called
    finding_arg = vault.write_note.call_args.kwargs.get("model")
    assert isinstance(finding_arg, Finding)
    assert finding_arg.cwe == "CWE-611"
    assert finding_arg.cvss == 9.4


def test_orchestrator_returns_failure_summary_when_all_methods_negative() -> None:
    # External file: 200 but no passwd. Internal entity: 200 but no marker.
    # Blind boolean: identical baseline+probe → no signal.
    ctx = _make_ctx([
        "HTTP/1.1 400 Bad Request\n\n",     # external_file negative
        "HTTP/1.1 200 OK\n\n{}",            # internal_entity negative
        "HTTP/1.1 200 OK\n\nok",            # blind baseline
        "HTTP/1.1 200 OK\n\nok",            # blind probe (identical)
    ])
    result = step_xxe_oob_cascade(ctx)
    assert not result.passed
    assert "all 3 XXE methods failed" in (result.message or "")


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx([], args={})
    result: StepResult = step_xxe_oob_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")
