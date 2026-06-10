"""Unit tests for rest_header_injection engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.rest_header_injection import (
    step_rest_header_injection,
)
from hellhound.vault.schema import Finding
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
    result = step_rest_header_injection(ctx)
    assert result.passed is False
    assert "target" in result.message


# ---------------------------------------------------------------------------
# test_no_finding_when_baseline_and_probes_match
# ---------------------------------------------------------------------------


def test_no_finding_when_baseline_and_probes_match() -> None:
    """All probes return same as baseline → no findings."""
    responses = [
        "HTTP/1.1 200 OK\n\n{\"data\": \"response\"}",  # baseline GET
        "HTTP/1.1 200 OK\n\n{\"data\": \"response\"}",  # X-Forwarded-For
        "HTTP/1.1 200 OK\n\n{\"data\": \"response\"}",  # X-Original-URL
        "HTTP/1.1 200 OK\n\n{\"data\": \"response\"}",  # Host
        "HTTP/1.1 200 OK\n\n{\"data\": \"response\"}",  # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is False
    assert "no header trust signal" in result.message


# ---------------------------------------------------------------------------
# test_writes_finding_when_status_changes_with_header
# ---------------------------------------------------------------------------


def test_writes_finding_when_status_changes_with_header() -> None:
    """Baseline 200, X-Forwarded-For injection returns 401 → Finding."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-200"

    responses = [
        "HTTP/1.1 200 OK\n\n{\"data\": \"ok\"}",       # baseline
        "HTTP/1.1 401 Unauthorized\n\n{}",             # X-Forwarded-For
        "HTTP/1.1 200 OK\n\n{\"data\": \"ok\"}",       # X-Original-URL
        "HTTP/1.1 200 OK\n\n{\"data\": \"ok\"}",       # Host
        "HTTP/1.1 200 OK\n\n{\"data\": \"ok\"}",       # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    assert result.finding_id == "F-200"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-290"  # X-Forwarded-For = spoofing
    assert model.cvss == 5.3  # X-Forwarded-For severity


# ---------------------------------------------------------------------------
# test_writes_finding_when_length_diverges
# ---------------------------------------------------------------------------


def test_writes_finding_when_length_diverges() -> None:
    """Baseline body ~50B, Host injection returns body >150B → Finding."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-201"

    baseline_body = "ok"
    injected_body = "x" * 200  # >100B delta from baseline

    responses = [
        f"HTTP/1.1 200 OK\n\n{baseline_body}",        # baseline
        f"HTTP/1.1 200 OK\n\n{baseline_body}",        # X-Forwarded-For
        f"HTTP/1.1 200 OK\n\n{baseline_body}",        # X-Original-URL
        f"HTTP/1.1 200 OK\n\n{injected_body}",        # Host injection
        f"HTTP/1.1 200 OK\n\n{baseline_body}",        # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    assert result.finding_id == "F-201"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-444"  # Host header = CWE-444
    assert model.cvss == 7.5  # Host header severity


# ---------------------------------------------------------------------------
# test_writes_finding_when_set_cookie_introduced
# ---------------------------------------------------------------------------


def test_writes_finding_when_set_cookie_introduced() -> None:
    """Baseline has no Set-Cookie, X-Original-URL injection introduces one → Finding."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-202"

    baseline_resp = "HTTP/1.1 200 OK\n\n{\"data\": \"ok\"}"
    injected_resp = "HTTP/1.1 200 OK\nSet-Cookie: injected=true\n\n{\"data\": \"ok\"}"

    responses = [
        baseline_resp,                     # baseline
        baseline_resp,                     # X-Forwarded-For
        injected_resp,                     # X-Original-URL
        baseline_resp,                     # Host
        baseline_resp,                     # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    assert result.finding_id == "F-202"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-444"


# ---------------------------------------------------------------------------
# test_writes_finding_when_location_reflects_injected_host
# ---------------------------------------------------------------------------


def test_writes_finding_when_location_reflects_injected_host() -> None:
    """X-Forwarded-Host injection reflected in Location header → Finding."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-203"

    baseline_resp = "HTTP/1.1 302 Found\nLocation: https://10.0.0.1/callback\n\n"
    injected_resp = "HTTP/1.1 302 Found\nLocation: https://evil.com/callback\n\n"

    responses = [
        baseline_resp,                     # baseline
        baseline_resp,                     # X-Forwarded-For
        baseline_resp,                     # X-Original-URL
        baseline_resp,                     # Host
        injected_resp,                     # X-Forwarded-Host injection
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    assert result.finding_id == "F-203"
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-444"


# ---------------------------------------------------------------------------
# test_severity_high_for_host_injections
# ---------------------------------------------------------------------------


def test_severity_high_for_host_injections() -> None:
    """Host and X-Forwarded-Host injections should have CVSS 7.5 (high)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-204"

    responses = [
        "HTTP/1.1 200 OK\n\n{}",           # baseline
        "HTTP/1.1 200 OK\n\n{}",           # X-Forwarded-For (will not trigger)
        "HTTP/1.1 200 OK\n\n{}",           # X-Original-URL (will not trigger)
        "HTTP/1.1 401 OK\n\n{}",           # Host (will trigger, status changed)
        "HTTP/1.1 200 OK\n\n{}",           # X-Forwarded-Host (will not trigger)
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cvss == 7.5  # High severity for Host injection


# ---------------------------------------------------------------------------
# test_multiple_headers_trigger_multiple_findings
# ---------------------------------------------------------------------------


def test_multiple_headers_trigger_multiple_findings() -> None:
    """Multiple injections trigger different findings → multiple write_note calls."""
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-205", "F-206"]

    responses = [
        "HTTP/1.1 200 OK\n\n{}",           # baseline
        "HTTP/1.1 401 OK\n\n{}",           # X-Forwarded-For (status changed)
        "HTTP/1.1 200 OK\n\n{}",           # X-Original-URL
        "HTTP/1.1 403 OK\n\n{}",           # Host (status changed)
        "HTTP/1.1 200 OK\n\n{}",           # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    assert vault.write_note.call_count == 2
    assert len(result.evidence) == 2


# ---------------------------------------------------------------------------
# test_extract_host_and_port_from_url
# ---------------------------------------------------------------------------


def test_extract_host_and_port_from_url() -> None:
    """Verify correct host/port extraction for Finding.host/port fields."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-207"

    responses = [
        "HTTP/1.1 200 OK\n\n{}",           # baseline
        "HTTP/1.1 401 OK\n\n{}",           # X-Forwarded-For (trigger)
        "HTTP/1.1 200 OK\n\n{}",           # X-Original-URL
        "HTTP/1.1 200 OK\n\n{}",           # Host
        "HTTP/1.1 200 OK\n\n{}",           # X-Forwarded-Host
    ]

    ctx = _make_ctx(
        vault=vault,
        http_responses=responses,
        args={"target": "https://example.com:8443/api/resource"},
    )

    result = step_rest_header_injection(ctx)

    assert result.passed is True
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.host == "example.com"
    assert model.port == 8443
