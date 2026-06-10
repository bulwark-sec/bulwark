"""Unit tests for lfi_payload_cascade engine-step."""
import base64
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.lfi_payload_cascade import (
    _CascadeAttempt,
    _method_log_poisoning,
    _method_nullbyte,
    _method_path_traversal,
    _method_php_filter,
    step_lfi_payload_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx


def _make_ctx(http_response: str = "", **overrides: Any) -> StepContext:
    overrides.setdefault("args", {"target": "http://10.0.0.1/page?file=", "vector": "file"})
    return make_step_ctx(http_response, **overrides)


# ---------------------------------------------------------------------------
# Path traversal — positive + negative
# ---------------------------------------------------------------------------

def test_path_traversal_positive_when_etc_passwd_returned() -> None:
    ctx = _make_ctx(
        http_response="HTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash\nbin:x:1:1:bin:/bin:/sbin/nologin\n"
    )
    attempt = _method_path_traversal(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is not None
    assert attempt.succeeded
    assert "root:x:0:0:" in attempt.evidence_text


def test_path_traversal_negative_when_no_passwd_marker() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\n<html>Welcome</html>")
    attempt = _method_path_traversal(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is None


# ---------------------------------------------------------------------------
# PHP filter — positive + negative
# ---------------------------------------------------------------------------

def test_php_filter_positive_when_base64_response_returned() -> None:
    body = base64.b64encode(b"<?php echo 'hello'; ?> " * 20).decode()  # >100 bytes
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_php_filter(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is not None
    assert attempt.succeeded


def test_php_filter_negative_when_response_not_base64() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\n<html>regular response</html>")
    attempt = _method_php_filter(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is None


# ---------------------------------------------------------------------------
# Log poisoning — positive + negative
# ---------------------------------------------------------------------------

def test_log_poisoning_positive_when_marker_echoes_in_log_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two calls: 1) inject marker via User-Agent, 2) read access.log via LFI."""
    monkeypatch.setattr("secrets.token_hex", lambda n: "deadbeef")
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = "172.18.0.5"
    ctx = StepContext(
        sandbox=sandbox,
        vault=MagicMock(),
        scope=MagicMock(),
        audit=MagicMock(),
        args={"target": "http://10.0.0.1/page?file=", "vector": "file"},
    )
    # First call: inject marker (returns 200, no signal yet)
    # Second call: read /var/log/apache2/access.log, marker present
    responses = iter([
        ExecResult(
            stdout="HTTP/1.1 200 OK\n\n<html>page</html>",
            stderr="", exit_code=0, truncated=False,
        ),
        ExecResult(
            stdout=(
                'HTTP/1.1 200 OK\n\n10.0.0.1 - - [01/Jan/2026] "GET / HTTP/1.1" 200 - '
                '"HH-deadbeef-MARKER" "Mozilla/5.0"'
            ),
            stderr="", exit_code=0, truncated=False,
        ),
    ])
    ctx.http = MagicMock(side_effect=lambda *a, **k: next(responses))  # type: ignore[method-assign]
    attempt = _method_log_poisoning(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is not None
    assert attempt.succeeded
    assert "HH-deadbeef" in attempt.evidence_text


def test_log_poisoning_negative_when_marker_not_in_log() -> None:
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = "172.18.0.5"
    ctx = StepContext(
        sandbox=sandbox,
        vault=MagicMock(),
        scope=MagicMock(),
        audit=MagicMock(),
        args={"target": "http://10.0.0.1/page?file=", "vector": "file"},
    )
    # Both calls return generic 200 with no marker
    ctx.http = MagicMock(  # type: ignore[method-assign]
        return_value=ExecResult(
            stdout="HTTP/1.1 200 OK\n\nno marker here",
            stderr="", exit_code=0, truncated=False,
        )
    )
    attempt = _method_log_poisoning(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is None


# ---------------------------------------------------------------------------
# Nullbyte — positive + negative
# ---------------------------------------------------------------------------

def test_nullbyte_positive_when_etc_passwd_returned_with_nullbyte() -> None:
    ctx = _make_ctx(
        http_response="HTTP/1.1 200 OK\n\nroot:x:0:0:root:/root:/bin/bash\n"
    )
    attempt = _method_nullbyte(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is not None
    assert attempt.succeeded


def test_nullbyte_negative_when_no_passwd() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\n<html>nothing</html>")
    attempt = _method_nullbyte(ctx, target="http://10.0.0.1/page?file=", vector="file")
    assert attempt is None


# ---------------------------------------------------------------------------
# Top-level orchestrator
# ---------------------------------------------------------------------------

def test_step_returns_first_passing_attempt_and_writes_finding(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """path_traversal fails → php_filter succeeds → step returns immediately."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-010"
    ctx = _make_ctx(vault=vault)

    monkeypatch.setattr(
        "hellhound.agent.engine_steps.lfi_payload_cascade._method_path_traversal",
        lambda ctx, **k: None,
    )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.lfi_payload_cascade._method_php_filter",
        lambda ctx, **k: _CascadeAttempt(
            method="php_filter",
            evidence_text="decoded 420 bytes",
            payload="php://filter/convert.base64-encode/resource=index.php",
            succeeded=True,
            raw_response="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nPD9waHAg...",
        ),
    )

    result = step_lfi_payload_cascade(ctx)

    assert result.passed is True
    assert result.finding_id == "F-010"
    assert "php_filter" in result.message
    vault.write_note.assert_called_once()


def test_step_returns_failed_when_all_methods_negative(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """All 4 methods returning None → passed=False."""
    ctx = _make_ctx()
    for fn in (
        "_method_path_traversal",
        "_method_php_filter",
        "_method_log_poisoning",
        "_method_nullbyte",
    ):
        monkeypatch.setattr(
            f"hellhound.agent.engine_steps.lfi_payload_cascade.{fn}",
            lambda ctx, **k: None,
        )
    result = step_lfi_payload_cascade(ctx)
    assert result.passed is False
    assert "failed" in result.message


def test_step_log_poisoning_marks_rce_and_critical_cvss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """log_poisoning success → is_rce=True → CVSS 9.8 + RCE hint in result."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-011"
    ctx = _make_ctx(vault=vault)

    for fn in ("_method_path_traversal", "_method_php_filter"):
        monkeypatch.setattr(
            f"hellhound.agent.engine_steps.lfi_payload_cascade.{fn}",
            lambda ctx, **k: None,
        )
    monkeypatch.setattr(
        "hellhound.agent.engine_steps.lfi_payload_cascade._method_log_poisoning",
        lambda ctx, **k: _CascadeAttempt(
            method="log_poisoning",
            evidence_text="marker 'HH-abc-MARKER' echoed in access.log",
            payload="../../../var/log/apache2/access.log",
            succeeded=True,
            is_rce=True,
            raw_response="HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nHH-abc-MARKER",
        ),
    )

    result = step_lfi_payload_cascade(ctx)

    assert result.passed is True
    assert "RCE" in result.message
    assert result.next_hint is not None
    assert "RCE" in result.next_hint
    # Verify CVSS 9.8 was used — inspect the Finding passed to write_note
    call_kwargs = vault.write_note.call_args
    model: Finding = call_kwargs.kwargs["model"]
    assert model.cvss == 9.8
    assert model.cvss_vector == "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
