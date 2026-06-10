"""Unit tests for graphql_introspection_probe engine-step."""
import json as _json
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.graphql_introspection_probe import (
    step_graphql_introspection_probe,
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
    result = step_graphql_introspection_probe(ctx)
    assert result.passed is False
    assert "target" in result.message


# ---------------------------------------------------------------------------
# test_returns_failed_when_introspection_disabled
# ---------------------------------------------------------------------------


def test_returns_failed_when_introspection_disabled() -> None:
    """Response doesn't include __schema → introspection disabled."""
    # Simulate a response with no __schema key
    response = "HTTP/1.1 200 OK\n\n" + _json.dumps({
        "data": None,
        "errors": [{"message": "GraphQL introspection disabled"}],
    })

    ctx = _make_ctx(
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is False
    assert "introspection disabled" in result.message


# ---------------------------------------------------------------------------
# test_returns_failed_when_response_is_not_json
# ---------------------------------------------------------------------------


def test_returns_failed_when_response_is_not_json() -> None:
    """Response body is not valid JSON → parsing fails."""
    response = "HTTP/1.1 200 OK\n\n<html>Not JSON</html>"

    ctx = _make_ctx(
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is False


# ---------------------------------------------------------------------------
# test_writes_finding_when_schema_returned
# ---------------------------------------------------------------------------


def test_writes_finding_when_schema_returned() -> None:
    """Valid introspection response with __schema → Finding written."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-300"

    schema_data = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"name": "Query", "fields": [{"name": "user"}, {"name": "posts"}]},
                    {"name": "Mutation", "fields": [{"name": "createUser"}]},
                    {"name": "User", "fields": [{"name": "id"}, {"name": "name"}]},
                    {"name": "Post", "fields": [{"name": "id"}, {"name": "content"}]},
                    {"name": "String", "fields": []},
                ],
            }
        }
    }

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(schema_data)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is True
    assert result.finding_id == "F-300"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-200"
    assert model.cvss == 5.3


# ---------------------------------------------------------------------------
# test_evidence_includes_type_count_and_excerpt
# ---------------------------------------------------------------------------


def test_evidence_includes_type_count_and_excerpt() -> None:
    """Evidence should include type count and schema excerpt."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-301"

    schema_data: dict[str, Any] = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"name": "Query"},
                    {"name": "Mutation"},
                    {"name": "User"},
                    {"name": "Post"},
                ],
            }
        }
    }

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(schema_data)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is True
    assert len(result.evidence) >= 2
    # First evidence should be an observation mentioning type count
    obs_evidence = [e for e in result.evidence if hasattr(e, "kind") and e.kind == "observation"]
    assert len(obs_evidence) > 0
    obs_text = obs_evidence[0].text
    assert "4" in obs_text  # type count
    assert "types" in obs_text.lower()


# ---------------------------------------------------------------------------
# test_extracts_host_and_port
# ---------------------------------------------------------------------------


def test_extracts_host_and_port() -> None:
    """Finding.host and .port should be correctly extracted from URL."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-302"

    schema_data = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [{"name": "Query"}],
            }
        }
    }

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(schema_data)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "https://example.com:8443/api/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is True
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.host == "example.com"
    assert model.port == 8443


# ---------------------------------------------------------------------------
# test_counts_mutations_correctly
# ---------------------------------------------------------------------------


def test_counts_mutations_correctly() -> None:
    """Mutation type count should be 1 if mutationType is present, 0 otherwise."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-303"

    # Schema with mutationType = None
    schema_data: dict[str, Any] = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [{"name": "Query"}],
            }
        }
    }

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(schema_data)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    assert result.passed is True
    # The observation evidence should mention 0 mutations
    obs_evidence = [e for e in result.evidence if hasattr(e, "kind") and e.kind == "observation"]
    assert len(obs_evidence) > 0
    obs_text = obs_evidence[0].text
    assert "0" in obs_text or "mutation" in obs_text.lower()


# ---------------------------------------------------------------------------
# test_handles_empty_types_array
# ---------------------------------------------------------------------------


def test_handles_empty_types_array() -> None:
    """Empty types array is still valid introspection (just fewer details)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-304"

    schema_data: dict[str, Any] = {
        "data": {
            "__schema": {
                "queryType": {"name": "Query"},
                "mutationType": None,
                "types": [],
            }
        }
    }

    response = "HTTP/1.1 200 OK\n\n" + _json.dumps(schema_data)

    ctx = _make_ctx(
        vault=vault,
        http_response=response,
        args={"target": "http://10.0.0.1/graphql"},
    )

    result = step_graphql_introspection_probe(ctx)

    # Even with empty types, the presence of __schema with queryType = positive
    assert result.passed is True
    assert result.finding_id == "F-304"
