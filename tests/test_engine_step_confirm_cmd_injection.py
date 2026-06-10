"""Unit tests for confirm_cmd_injection engine-step.

Each cascade method has its own positive + negative test. The
top-level step is tested separately for cascade ordering.
"""
import time
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.confirm_cmd_injection import (
    _method_oob_callback,
    _method_output_reflection,
    _method_time_delay,
    step_confirm_cmd_injection,
)
from hellhound.sandbox import ExecResult


def _make_ctx(**overrides: Any) -> StepContext:
    sandbox = overrides.pop("sandbox", MagicMock())
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = overrides.pop("bridge_ip", "172.18.0.5")
    return StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop("args", {"target": "http://10.129.50.1/capture", "vector": "filter"}),
        timeout_s=overrides.pop("timeout_s", 60),
    )


def test_oob_callback_positive_when_listener_receives_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """If the listener sees a connection within the OOB window, return success."""
    listener = MagicMock()
    listener.listener_id = "L-test"
    listener.port = 4444
    listener.poll.side_effect = [
        "",                                # first poll: nothing yet
        "Ncat: Connection from 10.129.50.1\n",  # second poll: hit
    ]

    def fake_start(*, sandbox: Any, listener_id: str, port: int | None = None) -> Any:
        sandbox._listeners[listener_id] = listener
        return listener

    monkeypatch.setattr(
        "hellhound.agent.engine_steps.confirm_cmd_injection._ReverseListener.start",
        fake_start,
    )

    ctx = _make_ctx()
    ctx.sandbox.execute = MagicMock(return_value=ExecResult(stdout="", stderr="", exit_code=0, truncated=False))  # type: ignore[method-assign]
    # http() is on the ctx — just stub it.
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=ExecResult(stdout="HTTP/1.1 200 OK\n", stderr="", exit_code=0, truncated=False)))

    attempt = _method_oob_callback(ctx, target="http://10.129.50.1/capture", vector="filter")

    assert attempt is not None
    assert attempt.method == "oob_callback"
    assert "Ncat: Connection from" in attempt.evidence_text


def test_oob_callback_negative_when_no_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    """If the listener stays silent for the full window, return None (no signal)."""
    listener = MagicMock()
    listener.listener_id = "L-test2"
    listener.port = 4445
    listener.poll.return_value = ""

    def fake_start(*, sandbox: Any, listener_id: str, port: int | None = None) -> Any:
        sandbox._listeners[listener_id] = listener
        return listener

    monkeypatch.setattr(
        "hellhound.agent.engine_steps.confirm_cmd_injection._ReverseListener.start",
        fake_start,
    )

    ctx = _make_ctx()
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=ExecResult(stdout="HTTP/1.1 302\n", stderr="", exit_code=0, truncated=False)))
    # Drastically shorten the polling window for the test.
    monkeypatch.setattr("hellhound.agent.engine_steps.confirm_cmd_injection._OOB_POLL_WINDOW_S", 0.5)
    monkeypatch.setattr("hellhound.agent.engine_steps.confirm_cmd_injection._OOB_POLL_INTERVAL_S", 0.1)

    attempt = _method_oob_callback(ctx, target="http://10.129.50.1/capture", vector="filter")
    assert attempt is None


def test_output_reflection_positive_when_marker_in_response(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx()
    fake_resp = ExecResult(
        stdout="HTTP/1.1 200 OK\n\n<html>...HH-deadbeef-MARKER...</html>",
        stderr="", exit_code=0, truncated=False,
    )
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=fake_resp))
    # Force a known token so we can assert on it
    monkeypatch.setattr("secrets.token_hex", lambda n: "deadbeef")

    attempt = _method_output_reflection(ctx, target="http://10.129.50.1/x", vector="q")

    assert attempt is not None
    assert attempt.succeeded
    assert "HH-deadbeef" in attempt.evidence_text


def test_output_reflection_negative_when_no_marker(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx()
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=ExecResult(        stdout="HTTP/1.1 200 OK\n\n<html>nothing reflected</html>",
        stderr="", exit_code=0, truncated=False,
    )))
    monkeypatch.setattr("secrets.token_hex", lambda n: "cafebabe")

    attempt = _method_output_reflection(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is None


def test_time_delay_positive_when_response_takes_longer_than_threshold(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx()
    call_count = {"i": 0}

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        call_count["i"] += 1
        # First call: baseline (fast). Second: with sleep payload (slow).
        if call_count["i"] == 1:
            time.sleep(0.05)
        else:
            time.sleep(4.5)
        return ExecResult(stdout="HTTP/1.1 200\n", stderr="", exit_code=0, truncated=False)

    monkeypatch.setattr(ctx, "http", fake_http)
    monkeypatch.setattr("hellhound.agent.engine_steps.confirm_cmd_injection._TIME_DELAY_THRESHOLD_S", 3.0)

    attempt = _method_time_delay(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is not None
    assert attempt.succeeded
    assert "delta" in attempt.evidence_text.lower()


def test_time_delay_negative_when_baseline_already_slow(monkeypatch: pytest.MonkeyPatch) -> None:
    """If baseline is 5s and payload-call is 5.1s, that's NOT a confirmation."""
    ctx = _make_ctx()

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        time.sleep(0.05)  # both calls equally fast
        return ExecResult(stdout="HTTP/1.1 200\n", stderr="", exit_code=0, truncated=False)

    monkeypatch.setattr(ctx, "http", fake_http)

    attempt = _method_time_delay(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is None


def test_error_injection_positive_when_shell_error_in_response(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx()
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=ExecResult(        stdout="HTTP/1.1 500\n\nsh: 1: Syntax error: Unterminated quoted string",
        stderr="", exit_code=0, truncated=False,
    )))
    from hellhound.agent.engine_steps.confirm_cmd_injection import _method_error_injection
    attempt = _method_error_injection(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is not None
    assert attempt.succeeded
    assert "Syntax error" in attempt.evidence_text


def test_error_injection_negative_when_no_shell_error(monkeypatch: pytest.MonkeyPatch) -> None:
    ctx = _make_ctx()
    monkeypatch.setattr(ctx, "http", MagicMock(return_value=ExecResult(        stdout="HTTP/1.1 200 OK\n\n<html>normal response</html>",
        stderr="", exit_code=0, truncated=False,
    )))
    from hellhound.agent.engine_steps.confirm_cmd_injection import _method_error_injection
    attempt = _method_error_injection(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is None


def test_pcap_size_positive_when_payload_grows_pcap(monkeypatch: pytest.MonkeyPatch) -> None:
    """For /capture-style endpoints: a payload that triggers extra net traffic
    yields a larger PCAP than the baseline (no payload)."""
    ctx = _make_ctx(args={"target": "http://10.129.50.1/capture", "vector": "filter", "download_path": "/download"})
    # First http: baseline (small PCAP). Second http: trigger payload. Third: download both PCAPs.
    sizes = iter([
        ExecResult(stdout="HTTP/1.1 302\nLocation: /data/1\n", stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="HTTP/1.1 302\nLocation: /data/2\n", stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="HTTP/1.1 200\nContent-Length: 24\n\n" + ("\x00" * 24), stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="HTTP/1.1 200\nContent-Length: 9935\n\n" + ("\x00" * 200), stderr="", exit_code=0, truncated=False),
    ])
    monkeypatch.setattr(ctx, "http", MagicMock(side_effect=lambda *a, **k: next(sizes)))

    from hellhound.agent.engine_steps.confirm_cmd_injection import _method_pcap_size
    attempt = _method_pcap_size(ctx, target="http://10.129.50.1/capture", vector="filter")

    assert attempt is not None
    assert attempt.succeeded
    assert "size delta" in attempt.evidence_text.lower()


def test_pcap_size_skipped_when_no_download_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """If args don't include download_path, the method skips (returns None)."""
    ctx = _make_ctx(args={"target": "http://10.129.50.1/x", "vector": "q"})
    from hellhound.agent.engine_steps.confirm_cmd_injection import _method_pcap_size
    attempt = _method_pcap_size(ctx, target="http://10.129.50.1/x", vector="q")
    assert attempt is None


def test_step_returns_first_passing_attempt_and_writes_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If method 1 fails but method 2 passes, the step writes a Finding via
    method 2 and returns immediately (no further methods tried)."""
    from hellhound.agent.engine_steps.confirm_cmd_injection import _CascadeAttempt
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-042"
    ctx = _make_ctx(vault=vault)

    monkeypatch.setattr(
        "hellhound.agent.engine_steps.confirm_cmd_injection._method_oob_callback",
        lambda ctx, **k: None,
    )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.confirm_cmd_injection._method_pcap_size",
        lambda ctx, **k: _CascadeAttempt(
            method="pcap_size", evidence_text="size delta 200B", payload=";ping", succeeded=True,
        ),
    )

    result = step_confirm_cmd_injection(ctx)

    assert result.passed is True
    assert result.finding_id == "F-042"
    assert "pcap_size" in result.message
    vault.write_note.assert_called_once()


def test_step_returns_failed_when_all_methods_negative(monkeypatch: pytest.MonkeyPatch) -> None:
    """All 5 methods returning None → passed=False with attempt summary."""
    ctx = _make_ctx()
    for fn in ("_method_oob_callback", "_method_pcap_size", "_method_output_reflection",
               "_method_error_injection", "_method_time_delay"):
        monkeypatch.setattr(f"hellhound.agent.engine_steps.confirm_cmd_injection.{fn}",
                            lambda ctx, **k: None)
    result = step_confirm_cmd_injection(ctx)
    assert result.passed is False
    assert "all 5" in result.message or "failed" in result.message
