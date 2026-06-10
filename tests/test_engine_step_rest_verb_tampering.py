"""Unit tests for rest_verb_tampering engine-step."""
from typing import Any, cast
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.rest_verb_tampering import (
    _severity_for,
    step_rest_verb_tampering,
)
from hellhound.vault.schema import Finding, HttpRequestEvidence
from tests.conftest import make_step_ctx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_ctx(http_responses: list[str] | str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", { "target": "http://10.0.0.1/api/resource", })
    return make_step_ctx(http_responses, **overrides)


# ---------------------------------------------------------------------------
# test_returns_failed_when_no_target
# ---------------------------------------------------------------------------


def test_returns_failed_when_no_target() -> None:
    """Missing target arg → immediate StepResult(passed=False)."""
    ctx = _make_ctx(args={})
    result = step_rest_verb_tampering(ctx)
    assert result.passed is False
    assert "target" in result.message


# ---------------------------------------------------------------------------
# test_writes_finding_when_get_blocked_but_put_succeeds
# ---------------------------------------------------------------------------


def test_writes_finding_when_get_blocked_but_put_succeeds() -> None:
    """GET=403, PUT=200 → Finding with CVSS 8.6 (high impact)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-100"

    # Simulate 6 verb probes: GET/POST/PUT/PATCH/DELETE/HEAD
    # GET=403 (blocked), PUT=200 (success), others can be anything
    responses = [
        "HTTP/1.1 403 Forbidden\n\n{\"error\": \"forbidden\"}",  # GET
        "HTTP/1.1 403 Forbidden\n\n{\"error\": \"forbidden\"}",  # POST
        "HTTP/1.1 200 OK\n\n{\"updated\": true}",                # PUT <- ANOMALY
        "HTTP/1.1 403 Forbidden\n\n{}",                          # PATCH
        "HTTP/1.1 403 Forbidden\n\n{}",                          # DELETE
        "HTTP/1.1 403 Forbidden\n\n{}",                          # HEAD
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_verb_tampering(ctx)

    assert result.passed is True
    assert result.finding_id == "F-100"
    # Check evidence contains PUT
    assert any(isinstance(e, HttpRequestEvidence) and e.method == "PUT" for e in result.evidence)
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-862"
    assert model.cvss == 8.6  # HIGH impact for PUT


def test_writes_finding_when_get_blocked_but_post_succeeds() -> None:
    """GET=401, POST=201 → Finding with CVSS 7.5 (medium impact)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-101"

    responses = [
        "HTTP/1.1 401 Unauthorized\n\n{}",    # GET
        "HTTP/1.1 201 Created\n\n{\"id\": 1}",  # POST <- ANOMALY
        "HTTP/1.1 401 Unauthorized\n\n{}",    # PUT
        "HTTP/1.1 401 Unauthorized\n\n{}",    # PATCH
        "HTTP/1.1 401 Unauthorized\n\n{}",    # DELETE
        "HTTP/1.1 401 Unauthorized\n\n{}",    # HEAD
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_verb_tampering(ctx)

    assert result.passed is True
    assert result.finding_id == "F-101"
    # Check evidence contains POST
    assert any(isinstance(e, HttpRequestEvidence) and e.method == "POST" for e in result.evidence)
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-862"
    assert model.cvss == 7.5  # MEDIUM impact for POST


def test_writes_finding_when_get_blocked_but_delete_succeeds() -> None:
    """GET=405, DELETE=204 → Finding with CVSS 8.6 (high impact)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-102"

    responses = [
        "HTTP/1.1 405 Method Not Allowed\n\n{}",  # GET
        "HTTP/1.1 405 Method Not Allowed\n\n{}",  # POST
        "HTTP/1.1 405 Method Not Allowed\n\n{}",  # PUT
        "HTTP/1.1 405 Method Not Allowed\n\n{}",  # PATCH
        "HTTP/1.1 204 No Content\n\n",            # DELETE <- ANOMALY
        "HTTP/1.1 405 Method Not Allowed\n\n{}",  # HEAD
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_verb_tampering(ctx)

    assert result.passed is True
    # Check evidence contains DELETE
    assert any(isinstance(e, HttpRequestEvidence) and e.method == "DELETE" for e in result.evidence)
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cvss == 8.6


# ---------------------------------------------------------------------------
# test_no_finding_when_get_baseline_also_blocked_consistently
# ---------------------------------------------------------------------------


def test_no_finding_when_get_baseline_also_blocked_consistently() -> None:
    """All verbs return 403 (consistent) → no auth bypass signal → passed=False."""
    responses = [
        "HTTP/1.1 403 Forbidden\n\n{}",  # GET
        "HTTP/1.1 403 Forbidden\n\n{}",  # POST
        "HTTP/1.1 403 Forbidden\n\n{}",  # PUT
        "HTTP/1.1 403 Forbidden\n\n{}",  # PATCH
        "HTTP/1.1 403 Forbidden\n\n{}",  # DELETE
        "HTTP/1.1 403 Forbidden\n\n{}",  # HEAD
    ]

    ctx = _make_ctx(
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_verb_tampering(ctx)

    assert result.passed is False
    assert "no verb-tampering signal" in result.message


# ---------------------------------------------------------------------------
# test_no_finding_when_get_succeeds_too
# ---------------------------------------------------------------------------


def test_no_finding_when_get_succeeds_too() -> None:
    """GET=200, POST=200, PUT=200 (consistent auth) → no bypass signal → passed=False."""
    responses = [
        "HTTP/1.1 200 OK\n\n{}",  # GET
        "HTTP/1.1 200 OK\n\n{}",  # POST
        "HTTP/1.1 200 OK\n\n{}",  # PUT
        "HTTP/1.1 200 OK\n\n{}",  # PATCH
        "HTTP/1.1 200 OK\n\n{}",  # DELETE
        "HTTP/1.1 200 OK\n\n{}",  # HEAD
    ]

    ctx = _make_ctx(
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_verb_tampering(ctx)

    assert result.passed is False
    assert "no verb-tampering signal" in result.message


# ---------------------------------------------------------------------------
# test_severity_high_impact_for_put_delete
# ---------------------------------------------------------------------------


def test_severity_high_impact_for_put_delete() -> None:
    """PUT and DELETE should have CVSS 8.6 (high impact)."""
    cvss_put, vector_put = _severity_for("PUT")
    assert cvss_put == 8.6
    assert "H/A:H" in vector_put  # Impact includes Availability

    cvss_del, vector_del = _severity_for("DELETE")
    assert cvss_del == 8.6
    assert "H/A:H" in vector_del


def test_severity_medium_impact_for_post_patch() -> None:
    """POST and PATCH should have CVSS 7.5 (medium impact)."""
    cvss_post, vector_post = _severity_for("POST")
    assert cvss_post == 7.5
    assert "I:H" in vector_post

    cvss_patch, vector_patch = _severity_for("PATCH")
    assert cvss_patch == 7.5
    assert "I:H" in vector_patch


def test_severity_low_impact_for_head() -> None:
    """HEAD should have CVSS 5.3 (info disclosure only)."""
    cvss_head, vector_head = _severity_for("HEAD")
    assert cvss_head == 5.3
    assert "C:L" in vector_head  # Low Confidentiality impact


# ---------------------------------------------------------------------------
# test_returns_failed_when_get_probe_fails
# ---------------------------------------------------------------------------


def test_returns_failed_when_get_probe_fails() -> None:
    """If GET itself fails, cannot establish baseline → passed=False."""
    # Simulate GET failing (e.g., connection error)
    ctx = _make_ctx(
        http_responses=[],  # No responses = no http calls succeed
        args={"target": "http://10.0.0.1/api/resource"},
    )
    # Force the http mock to raise on first call
    cast(MagicMock, ctx.http).side_effect = Exception("Connection refused")

    result = step_rest_verb_tampering(ctx)

    assert result.passed is False
    assert "GET probe failed" in result.message


# ---------------------------------------------------------------------------
# test_custom_verbs_list
# ---------------------------------------------------------------------------


def test_custom_verbs_list() -> None:
    """User provides custom verbs_to_try → use only those."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-103"

    responses = [
        "HTTP/1.1 403 Forbidden\n\n{}",    # GET (always tried)
        "HTTP/1.1 200 OK\n\n{}",           # OPTIONS (custom)
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={
            "target": "http://10.0.0.1/api/resource",
            "verbs_to_try": ["OPTIONS"],
        },
    )

    result = step_rest_verb_tampering(ctx)

    # GET 403 but OPTIONS 200 should trigger a finding for OPTIONS
    # However, OPTIONS has no impact mapping, so low severity applies
    assert result.passed is True


# ---------------------------------------------------------------------------
# test_auth_session_bearer
# ---------------------------------------------------------------------------


def test_auth_session_bearer() -> None:
    """Bearer token is passed correctly as Authorization header."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-104"

    responses = [
        "HTTP/1.1 200 OK\n\n{}",  # GET with auth
        "HTTP/1.1 200 OK\n\n{}",  # POST with auth
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={
            "target": "http://10.0.0.1/api/resource",
            "auth_session": "Bearer mytoken123",
            "verbs_to_try": ["POST"],
        },
    )

    result = step_rest_verb_tampering(ctx)

    # No anomaly (both 200)
    assert result.passed is False

    # Verify Authorization header was passed
    calls = cast(MagicMock, ctx.http).call_args_list
    get_call = calls[0]
    assert get_call.kwargs["headers"].get("Authorization") == "Bearer mytoken123"
