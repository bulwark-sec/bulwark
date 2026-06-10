"""Unit tests for idor_cascade engine-step."""
from typing import Any, cast
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.idor_cascade import (
    _CascadeAttempt,
    _strategy_sequential_id,
    _strategy_user_id_param,
    _strategy_uuid_swap,
    step_idor_cascade,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_ctx(http_responses: list[str] | str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", { "target": "http://10.0.0.1/api/users/42", })
    return make_step_ctx(http_responses, **overrides)


# ---------------------------------------------------------------------------
# _strategy_sequential_id — positive + negative
# ---------------------------------------------------------------------------

def test_sequential_id_positive_when_neighbor_returns_different_content() -> None:
    """Neighbor returns a 200 that is >200B larger AND exposes an identity
    field (email) — the high-confidence IDOR signal after the tightening."""
    baseline_body = "HTTP/1.1 200 OK\n\n" + '{"id":42}'
    neighbor_body = (
        "HTTP/1.1 200 OK\n\n"
        '{"id":43,"email":"victim@corp.com","name":"Victim Q","bio":"' + "y" * 400 + '"}'
    )

    # First call: baseline (42); second call: neighbor (43)
    ctx = _make_ctx(http_responses=[baseline_body, neighbor_body])
    attempt = _strategy_sequential_id(
        ctx,
        target="http://10.0.0.1/api/users/42",
        auth_headers={},
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.method == "sequential_id"
    assert "42" in attempt.evidence_text
    assert "43" in attempt.evidence_text


def test_sequential_id_negative_without_business_field() -> None:
    """A 200 neighbor with a >200B delta but only volatile data (timestamps,
    nonces) and NO identity field must NOT confirm — the dynamic-content false
    positive the tightening kills."""
    baseline_body = "HTTP/1.1 200 OK\n\n" + '{"ts":"t0"}'
    no_field = "HTTP/1.1 200 OK\n\n" + '{"ts":"t1","nonce":"' + "z" * 400 + '"}'
    # baseline + 6 neighbors (deltas 1,-1,5,-5,10,-10), all big-but-fieldless.
    ctx = _make_ctx(http_responses=[baseline_body] + [no_field] * 6)
    attempt = _strategy_sequential_id(
        ctx,
        target="http://10.0.0.1/api/users/42",
        auth_headers={},
    )
    assert attempt is None


def test_sequential_id_negative_when_all_neighbors_same_size() -> None:
    """All neighbor responses have same size and content as baseline → None."""
    same_body = "HTTP/1.1 200 OK\n\n" + "x" * 200
    # Baseline + 6 neighbor probes (deltas: 1,-1,5,-5,10,-10) — but id=42-10=32 still valid
    ctx = _make_ctx(http_responses=[same_body] * 7)
    attempt = _strategy_sequential_id(
        ctx,
        target="http://10.0.0.1/api/users/42",
        auth_headers={},
    )
    assert attempt is None


def test_sequential_id_negative_when_no_numeric_id_in_url() -> None:
    """URL with no path segment numeric ID → None immediately."""
    ctx = _make_ctx()
    attempt = _strategy_sequential_id(
        ctx,
        target="http://10.0.0.1/api/users/me",
        auth_headers={},
    )
    assert attempt is None
    cast(MagicMock, ctx.http).assert_not_called()


# ---------------------------------------------------------------------------
# _strategy_uuid_swap — positive + negative
# ---------------------------------------------------------------------------

def test_uuid_swap_positive_when_random_uuid_returns_200() -> None:
    """Random UUID swap returns 200 → succeeded (rare but documented)."""
    ctx = _make_ctx(
        http_responses=["HTTP/1.1 200 OK\n\n{\"id\": \"other-user\", \"data\": \"secret\"}"]
    )
    attempt = _strategy_uuid_swap(
        ctx,
        target="http://10.0.0.1/api/users/550e8400-e29b-41d4-a716-446655440000",
        auth_headers={},
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.method == "uuid_swap"


def test_uuid_swap_negative_when_random_uuid_returns_non_200() -> None:
    """Random UUID returns 403/404 → None (expected default for most apps)."""
    ctx = _make_ctx(
        http_responses=["HTTP/1.1 403 Forbidden\n\n{\"error\": \"not found\"}"]
    )
    attempt = _strategy_uuid_swap(
        ctx,
        target="http://10.0.0.1/api/users/550e8400-e29b-41d4-a716-446655440000",
        auth_headers={},
    )
    assert attempt is None


def test_uuid_swap_negative_when_no_uuid_in_url() -> None:
    """URL with no UUID pattern → None, no HTTP call made."""
    ctx = _make_ctx()
    attempt = _strategy_uuid_swap(
        ctx,
        target="http://10.0.0.1/api/users/42",
        auth_headers={},
    )
    assert attempt is None
    cast(MagicMock, ctx.http).assert_not_called()


# ---------------------------------------------------------------------------
# _strategy_user_id_param — positive + negative
# ---------------------------------------------------------------------------

def test_user_id_param_positive_when_swap_returns_different_content() -> None:
    """Swapping user_id from 42 → 99 returns different 200 body → succeeded."""
    baseline_body = "HTTP/1.1 200 OK\n\n{\"user_id\": 42, \"email\": \"alice@example.com\"}"
    swapped_body = "HTTP/1.1 200 OK\n\n{\"user_id\": 99, \"email\": \"bob@example.com\", \"extra\": \"" + "x" * 100 + "\"}"
    ctx = _make_ctx(http_responses=[baseline_body, swapped_body])
    attempt = _strategy_user_id_param(
        ctx,
        target="http://10.0.0.1/api/profile?user_id=42",
        auth_headers={},
        alt_user_id="99",
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.method == "user_id_param"
    assert "user_id=99" in attempt.payload_url


def test_user_id_param_negative_when_swap_returns_same_content() -> None:
    """Server returns identical body regardless of user_id → None."""
    same_body = "HTTP/1.1 200 OK\n\n{\"user_id\": 42, \"email\": \"alice@example.com\"}"
    ctx = _make_ctx(http_responses=[same_body, same_body])
    attempt = _strategy_user_id_param(
        ctx,
        target="http://10.0.0.1/api/profile?user_id=42",
        auth_headers={},
        alt_user_id="99",
    )
    assert attempt is None


def test_user_id_param_negative_when_no_alt_user_id() -> None:
    """alt_user_id not provided → None immediately, no HTTP call."""
    ctx = _make_ctx()
    attempt = _strategy_user_id_param(
        ctx,
        target="http://10.0.0.1/api/profile?user_id=42",
        auth_headers={},
        alt_user_id=None,
    )
    assert attempt is None
    cast(MagicMock, ctx.http).assert_not_called()


def test_user_id_param_negative_when_no_param_in_url() -> None:
    """URL has no user_id/uid/user param → None, no HTTP call."""
    ctx = _make_ctx()
    attempt = _strategy_user_id_param(
        ctx,
        target="http://10.0.0.1/api/users/42",
        auth_headers={},
        alt_user_id="99",
    )
    assert attempt is None
    cast(MagicMock, ctx.http).assert_not_called()


# ---------------------------------------------------------------------------
# Top-level orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_returns_first_positive_and_writes_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """sequential_id fails → uuid_swap skipped (no UUID) → user_id_param succeeds."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-011"
    ctx = _make_ctx(
        vault=vault,
        args={"target": "http://10.0.0.1/api/profile?user_id=42", "alt_user_id": "99"},
    )

    monkeypatch.setattr(
        "hellhound.agent.engine_steps.idor_cascade._strategy_sequential_id",
        lambda ctx, **k: None,
    )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.idor_cascade._strategy_uuid_swap",
        lambda ctx, **k: None,
    )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.idor_cascade._strategy_user_id_param",
        lambda ctx, **k: _CascadeAttempt(
            method="user_id_param",
            evidence_text="user_id swap: orig 50B vs swapped 150B",
            payload_url="http://10.0.0.1/api/profile?user_id=99",
            succeeded=True,
            response_stdout="HTTP/1.1 200 OK\r\nContent-Length: 150\r\n\r\n{\"id\":99,\"email\":\"victim@x\"}",
        ),
    )

    result = step_idor_cascade(ctx)

    assert result.passed is True
    assert result.finding_id == "F-011"
    assert "user_id_param" in result.message
    vault.write_note.assert_called_once()
    # Verify CWE-639 is set on the Finding
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cwe == "CWE-639"


def test_orchestrator_returns_failed_when_all_strategies_negative(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All 3 strategies returning None → passed=False."""
    ctx = _make_ctx()
    for fn in (
        "_strategy_sequential_id",
        "_strategy_uuid_swap",
        "_strategy_user_id_param",
    ):
        monkeypatch.setattr(
            f"hellhound.agent.engine_steps.idor_cascade.{fn}",
            lambda ctx, **k: None,
        )
    result = step_idor_cascade(ctx)
    assert result.passed is False
    assert "failed" in result.message


def test_orchestrator_missing_target_returns_failed() -> None:
    """No target arg → immediate StepResult(passed=False)."""
    ctx = _make_ctx(args={})
    result = step_idor_cascade(ctx)
    assert result.passed is False
    assert "target" in result.message
