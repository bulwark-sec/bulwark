"""Unit tests for ssrf_probe_cascade engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.ssrf_probe_cascade import (
    _method_file_scheme,
    _method_imds_aws,
    _method_imds_azure,
    _method_imds_gcp,
    _method_internal_range,
    step_ssrf_probe_cascade,
)
from hellhound.vault.schema import Finding
from tests.conftest import make_step_ctx


def _make_ctx(http_response: str = "", **overrides: Any) -> StepContext:
    overrides.setdefault(
        "args", {"target": "http://10.0.0.1/fetch?url=", "vector": "url"},
    )
    return make_step_ctx(http_response, **overrides)


# ---------------------------------------------------------------------------
# imds_aws
# ---------------------------------------------------------------------------

def test_imds_aws_positive_when_metadata_marker_present() -> None:
    body = "ami-id\ninstance-id\niam/\nplacement/\n"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_imds_aws(ctx, target="http://10.0.0.1/fetch?url=", vector="url")
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.severity == 9.6


def test_imds_aws_negative_when_no_marker() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 404 Not Found\n\n<html>nope</html>")
    attempt = _method_imds_aws(ctx, target="http://10.0.0.1/fetch?url=", vector="url")
    assert attempt is None


# ---------------------------------------------------------------------------
# imds_gcp + imds_azure
# ---------------------------------------------------------------------------

def test_imds_gcp_positive_when_compute_metadata_marker_present() -> None:
    body = '{"instance/service-accounts":{"default":{"email":"foo"}}}'
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_imds_gcp(ctx, target="http://10.0.0.1/fetch?url=", vector="url")
    assert attempt is not None
    assert attempt.severity == 9.6


def test_imds_azure_positive_when_azure_marker_present() -> None:
    body = '{"compute":{"vmId":"abc","subscriptionId":"def"}}'
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_imds_azure(ctx, target="http://10.0.0.1/fetch?url=", vector="url")
    assert attempt is not None
    assert attempt.severity == 9.6


# ---------------------------------------------------------------------------
# internal_range
# ---------------------------------------------------------------------------

def test_internal_range_positive_when_2xx_with_body() -> None:
    body = "<html><body>internal admin panel — welcome</body></html>"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_internal_range(
        ctx, target="http://10.0.0.1/fetch?url=", vector="url",
    )
    assert attempt is not None
    assert attempt.succeeded
    assert attempt.severity == 8.2


def test_internal_range_negative_when_short_body() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\nok\n")
    attempt = _method_internal_range(
        ctx, target="http://10.0.0.1/fetch?url=", vector="url",
    )
    assert attempt is None


def test_internal_range_negative_on_5xx() -> None:
    ctx = _make_ctx(
        http_response="HTTP/1.1 502 Bad Gateway\n\n<html>upstream timeout</html>",
    )
    attempt = _method_internal_range(
        ctx, target="http://10.0.0.1/fetch?url=", vector="url",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# file_scheme
# ---------------------------------------------------------------------------

def test_file_scheme_positive_when_etc_passwd_returned() -> None:
    body = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:/:/usr/sbin/nologin\n"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}")
    attempt = _method_file_scheme(
        ctx, target="http://10.0.0.1/fetch?url=", vector="url",
    )
    assert attempt is not None
    assert attempt.severity == 7.5


def test_file_scheme_negative_when_no_passwd_marker() -> None:
    ctx = _make_ctx(http_response="HTTP/1.1 200 OK\n\nfile not found")
    attempt = _method_file_scheme(
        ctx, target="http://10.0.0.1/fetch?url=", vector="url",
    )
    assert attempt is None


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_writes_finding_on_first_positive() -> None:
    # AWS marker present → method 1 of 5 wins.
    body = "ami-id\niam/\n"
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-042"
    ctx = _make_ctx(http_response=f"HTTP/1.1 200 OK\n\n{body}", vault=vault)
    result = step_ssrf_probe_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-042"
    assert "imds_aws" in (result.message or "")
    # vault.write_note called with a Finding model
    assert vault.write_note.called
    finding_arg = vault.write_note.call_args.kwargs.get("model") \
        or vault.write_note.call_args.args[1]
    assert isinstance(finding_arg, Finding)
    assert finding_arg.cwe == "CWE-918"
    assert finding_arg.cvss == 9.6
    assert finding_arg.status == "confirmed"


def test_orchestrator_returns_failure_summary_when_all_methods_negative() -> None:
    # 404 with no markers — nothing fires.
    ctx = _make_ctx(http_response="HTTP/1.1 404\n\n")
    result = step_ssrf_probe_cascade(ctx)
    assert not result.passed
    assert "all 5 SSRF methods failed" in (result.message or "")


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx(http_response="", args={})
    result = step_ssrf_probe_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")
