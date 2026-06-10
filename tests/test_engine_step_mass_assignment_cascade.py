"""Unit tests for mass_assignment_cascade engine-step."""
from typing import Any, cast
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.mass_assignment_cascade import (
    _build_auth_headers,
    step_mass_assignment_cascade,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_ctx(http_responses: list[str] | str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", { "target": "http://10.0.0.1/api/users/me", })
    return make_step_ctx(http_responses, **overrides)


# ---------------------------------------------------------------------------
# test_step_returns_failed_when_no_target
# ---------------------------------------------------------------------------


def test_step_returns_failed_when_no_target() -> None:
    """Missing target arg → immediate StepResult(passed=False)."""
    ctx = _make_ctx(args={})
    result = step_mass_assignment_cascade(ctx)
    assert result.passed is False
    assert "target" in result.message


# ---------------------------------------------------------------------------
# test_step_writes_finding_when_field_reflects
# ---------------------------------------------------------------------------


def test_step_writes_finding_when_field_reflects() -> None:
    """POST accepted (200) and GET reflects field=value → Finding written with CWE-915."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-042"

    # Simulate: POST is_admin=true → 200; GET reflects {"is_admin": true, ...}
    post_body = "HTTP/1.1 200 OK\n\n{}"
    get_body = 'HTTP/1.1 200 OK\n\n{"is_admin": true, "username": "alice"}'

    ctx = _make_ctx(
        vault=vault,
        http_responses=[post_body, get_body],
        args={"target": "http://10.0.0.1/api/users/me"},
    )

    result = step_mass_assignment_cascade(ctx)

    assert result.passed is True
    assert result.finding_id == "F-042"
    assert "is_admin" in result.message
    vault.write_note.assert_called_once()
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-915"
    assert model.cvss == 7.5


# ---------------------------------------------------------------------------
# test_step_returns_failed_when_no_field_reflects
# ---------------------------------------------------------------------------


def test_step_returns_failed_when_no_field_reflects() -> None:
    """All 12 fields POSTed but none reflected in GET → passed=False."""
    # POST returns 200 for each, but GET body never has the field
    post_ok = "HTTP/1.1 200 OK\n\n{}"
    get_no_match = 'HTTP/1.1 200 OK\n\n{"unrelated": "data"}'

    # 12 fields x (1 POST + 1 GET) = 24 responses
    responses = []
    for _ in range(12):
        responses.append(post_ok)
        responses.append(get_no_match)

    ctx = _make_ctx(
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/users/me"},
    )
    result = step_mass_assignment_cascade(ctx)
    assert result.passed is False
    assert "12" in result.message


# ---------------------------------------------------------------------------
# test_step_skips_when_post_not_2xx
# ---------------------------------------------------------------------------


def test_step_skips_when_post_not_2xx() -> None:
    """POST returns 401 for all fields → no GET is made, all skipped → passed=False."""
    post_denied = "HTTP/1.1 401 Unauthorized\n\n{\"error\": \"unauthorized\"}"

    # Only POST responses — no GET should be triggered
    responses = [post_denied] * 12

    ctx = _make_ctx(
        http_responses=responses,
        args={"target": "http://10.0.0.1/api/users/me"},
    )
    result = step_mass_assignment_cascade(ctx)
    assert result.passed is False
    # 12 POST calls only (no GET calls since POSTs all failed)
    assert cast(MagicMock, ctx.http).call_count == 12


# ---------------------------------------------------------------------------
# test_step_returns_on_first_positive
# ---------------------------------------------------------------------------


def test_step_returns_on_first_positive() -> None:
    """First field (is_admin) reflects → second field is NOT tried."""
    post_ok = "HTTP/1.1 200 OK\n\n{}"
    get_reflects = 'HTTP/1.1 200 OK\n\n{"is_admin": true, "username": "alice"}'

    vault = MagicMock()
    vault.next_finding_id.return_value = "F-001"

    ctx = _make_ctx(
        vault=vault,
        # Only 2 responses needed: POST for is_admin, then GET; no more
        http_responses=[post_ok, get_reflects],
        args={"target": "http://10.0.0.1/api/users/me"},
    )

    result = step_mass_assignment_cascade(ctx)

    assert result.passed is True
    assert "is_admin" in result.message
    # Exactly 2 http calls: 1 POST + 1 GET for is_admin; no further calls
    assert cast(MagicMock, ctx.http).call_count == 2


# ---------------------------------------------------------------------------
# test_step_uses_verify_url_for_get_when_provided
# ---------------------------------------------------------------------------


def test_step_uses_verify_url_for_get_when_provided() -> None:
    """When verify_url is provided, GET goes to that URL instead of target."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-007"

    post_ok = "HTTP/1.1 200 OK\n\n{}"
    get_reflects = 'HTTP/1.1 200 OK\n\n{"is_admin": true}'

    ctx = _make_ctx(
        vault=vault,
        http_responses=[post_ok, get_reflects],
        args={
            "target": "http://10.0.0.1/api/users/me",
            "verify_url": "http://10.0.0.1/api/profile",
        },
    )

    result = step_mass_assignment_cascade(ctx)

    assert result.passed is True
    # Verify GET was called against verify_url
    calls = cast(MagicMock, ctx.http).call_args_list
    get_call = calls[1]
    assert get_call.args[1] == "http://10.0.0.1/api/profile"


# ---------------------------------------------------------------------------
# test_build_auth_headers_handles_bearer_cookie_and_raw_token
# ---------------------------------------------------------------------------


def test_build_auth_headers_handles_bearer_cookie_and_raw_token() -> None:
    """_build_auth_headers covers all three cases correctly."""
    # Bearer prefix
    headers = _build_auth_headers("Bearer mytoken123")
    assert headers == {"Authorization": "Bearer mytoken123"}

    # Cookie string (contains '=')
    headers = _build_auth_headers("session=abc123; csrftoken=xyz")
    assert headers == {"Cookie": "session=abc123; csrftoken=xyz"}

    # Raw token (no '=' → bare Bearer)
    headers = _build_auth_headers("rawtoken")
    assert headers == {"Authorization": "Bearer rawtoken"}

    # None → empty
    headers = _build_auth_headers(None)
    assert headers == {}
