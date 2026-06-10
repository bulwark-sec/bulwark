"""Unit tests for graphql_batching_probe engine-step."""
import json as _json
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.graphql_batching_probe import (
    step_graphql_batching_probe,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_ctx(http_response: str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", { "target": "http://10.0.0.1/graphql", })
    return make_step_ctx(http_response, **overrides)


# ---------------------------------------------------------------------------
# test_returns_failed_when_no_target
# ---------------------------------------------------------------------------


def test_returns_failed_when_no_target() -> None:
    """Missing target arg → immediate StepResult(passed=False)."""
    ctx = _make_ctx(args={})
    result = step_graphql_batching_probe(ctx)
    assert result.passed is False
    assert "target" in result.message


# ---------------------------------------------------------------------------
# test_returns_failed_when_batch_size_le_1
# ---------------------------------------------------------------------------


def test_returns_failed_when_batch_size_le_1() -> None:
    """batch_size <= 1 is invalid; must be > 1."""
    ctx = _make_ctx(
        args={"target": "http://10.0.0.1/graphql", "batch_size": 0},
    )
    result = step_graphql_batching_probe(ctx)
    assert result.passed is False
    assert "batch_size" in result.message or "must be" in result.message

    ctx = _make_ctx(
        args={"target": "http://10.0.0.1/graphql", "batch_size": 1},
    )
    result = step_graphql_batching_probe(ctx)
    assert result.passed is False
    assert "batch_size" in result.message or "must be" in result.message


# ---------------------------------------------------------------------------
# test_returns_failed_when_server_returns_non_array
# ---------------------------------------------------------------------------


def test_returns_failed_when_server_returns_non_array() -> None:
    """Server returns single object (not array) → batch rejected."""
    response = "HTTP/1.1 200 OK\n\n" + _json.dumps({
        "data": {"__typename": "Query"},
    })

    ctx = _make_ctx(
        http_response=response,
        args={"target": "http://10.0.0.1/graphql", "batch_size": 100},
    )

    result = step_graphql_batching_probe(ctx)

    assert result.passed is False
    assert "restricted" in result.message or "received" in result.message


# ---------------------------------------------------------------------------
# test_writes_finding_when_full_batch_responses_returned
# ---------------------------------------------------------------------------


def test_writes_finding_when_full_batch_responses_returned() -> None:
    """All batch_size responses returned → Finding written."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-500"

    batch_size = 100
    responses = [{"data": {"__typename": "Query"}} for _ in range(batch_size)]

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(responses)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "http://10.0.0.1/graphql", "batch_size": batch_size},
    )

    result = step_graphql_batching_probe(ctx)

    assert result.passed is True
    assert result.finding_id == "F-500"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-770"
    assert model.cvss == 6.5


# ---------------------------------------------------------------------------
# test_returns_failed_when_partial_responses_below_90pct
# ---------------------------------------------------------------------------


def test_returns_failed_when_partial_responses_below_90pct() -> None:
    """Only 50 responses for batch_size=100 (50%) → server limited batch."""
    batch_size = 100
    received_count = 50  # Only 50%, below 90% threshold

    responses = [{"data": {"__typename": "Query"}} for _ in range(received_count)]
    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(responses)

    ctx = _make_ctx(
        http_response=response,
        args={"target": "http://10.0.0.1/graphql", "batch_size": batch_size},
    )

    result = step_graphql_batching_probe(ctx)

    assert result.passed is False
    assert "restricted" in result.message or "received" in result.message


# ---------------------------------------------------------------------------
# test_returns_failed_when_response_is_not_json
# ---------------------------------------------------------------------------


def test_returns_failed_when_response_is_not_json() -> None:
    """Response body is not valid JSON → parsing fails."""
    response = "HTTP/1.1 200 OK\n\n<html>Not JSON</html>"

    ctx = _make_ctx(
        http_response=response,
        args={"target": "http://10.0.0.1/graphql", "batch_size": 100},
    )

    result = step_graphql_batching_probe(ctx)

    assert result.passed is False
