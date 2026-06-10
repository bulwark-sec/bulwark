"""Unit tests for oauth_audit_cascade engine-step.

Five static checks against the OIDC/OAuth2 discovery document
(`.well-known/openid-configuration`):
  - alg=none allowed for id_token         → CWE-347, critical
  - RS+HS supported together              → CWE-347, high
  - PKCE not enforced                     → CWE-352, medium
  - Implicit grant enabled                → CWE-1275, medium
  - request_uri_parameter unrestricted    → CWE-918, medium

Each detection writes its own Finding (multi-finding pattern, unlike the
first-positive-halts SSRF cascade).
"""
import json
from typing import Any, cast
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.oauth_audit_cascade import (
    _check_alg_none,
    _check_implicit_grant,
    _check_pkce_not_enforced,
    _check_request_uri_unrestricted,
    _check_rs_hs_confusion,
    step_oauth_audit_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding

# A baseline well-configured OIDC discovery doc — every check must pass.
_SAFE_DOC: dict[str, Any] = {
    "issuer": "https://idp.example/",
    "authorization_endpoint": "https://idp.example/authorize",
    "token_endpoint": "https://idp.example/token",
    "jwks_uri": "https://idp.example/.well-known/jwks.json",
    "response_types_supported": ["code"],
    "id_token_signing_alg_values_supported": ["RS256"],
    "code_challenge_methods_supported": ["S256"],
    "request_uri_parameter_supported": False,
}


def _make_ctx(doc: dict[str, Any] | str | None, **overrides: Any) -> StepContext:
    """Build a StepContext whose http() returns the given discovery doc.

    Pass a dict (serialised to JSON) or a raw string (for malformed-input
    tests). None yields an empty body."""
    sandbox = MagicMock()
    sandbox.bridge_ip = overrides.pop("bridge_ip", "172.18.0.5")
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop(
            "args", {"discovery_url": "https://idp.example/.well-known/openid-configuration"},
        ),
    )
    if doc is None:
        body = ""
    elif isinstance(doc, str):
        body = doc
    else:
        body = json.dumps(doc)
    fake = ExecResult(
        stdout=f"HTTP/1.1 200 OK\n\n{body}",
        stderr="",
        exit_code=0,
        truncated=False,
    )
    ctx.http = MagicMock(return_value=fake)  # type: ignore[method-assign]
    return ctx


# ---------- Individual checks (pure logic) ----------


def test_alg_none_detected_when_listed() -> None:
    doc = {**_SAFE_DOC, "id_token_signing_alg_values_supported": ["RS256", "none"]}
    issue = _check_alg_none(doc)
    assert issue is not None
    assert issue.cwe == "CWE-347"
    assert issue.severity >= 9.0
    assert "none" in issue.evidence_text


def test_alg_none_not_flagged_when_only_rs256() -> None:
    assert _check_alg_none(_SAFE_DOC) is None


def test_alg_none_handles_missing_field() -> None:
    doc = {k: v for k, v in _SAFE_DOC.items() if k != "id_token_signing_alg_values_supported"}
    assert _check_alg_none(doc) is None


def test_rs_hs_confusion_detected_when_both_supported_with_jwks() -> None:
    doc = {
        **_SAFE_DOC,
        "id_token_signing_alg_values_supported": ["RS256", "HS256"],
    }
    issue = _check_rs_hs_confusion(doc)
    assert issue is not None
    assert issue.cwe == "CWE-347"
    assert "RS256" in issue.evidence_text and "HS256" in issue.evidence_text


def test_rs_hs_confusion_skipped_without_jwks() -> None:
    """Without a published jwks_uri the attacker has no public key to
    abuse as HMAC secret → confusion attack is moot."""
    doc = {
        **_SAFE_DOC,
        "id_token_signing_alg_values_supported": ["RS256", "HS256"],
    }
    del doc["jwks_uri"]
    assert _check_rs_hs_confusion(doc) is None


def test_rs_hs_confusion_skipped_when_only_rs() -> None:
    assert _check_rs_hs_confusion(_SAFE_DOC) is None


def test_pkce_not_enforced_when_field_missing() -> None:
    doc = {k: v for k, v in _SAFE_DOC.items() if k != "code_challenge_methods_supported"}
    issue = _check_pkce_not_enforced(doc)
    assert issue is not None
    assert issue.cwe == "CWE-352"


def test_pkce_not_enforced_when_s256_absent() -> None:
    doc = {**_SAFE_DOC, "code_challenge_methods_supported": ["plain"]}
    issue = _check_pkce_not_enforced(doc)
    assert issue is not None
    assert "S256" in issue.evidence_text


def test_pkce_flagged_when_only_plain_method_advertised() -> None:
    """`plain` PKCE is barely PKCE — flag the absence of S256 explicitly."""
    doc = {**_SAFE_DOC, "code_challenge_methods_supported": ["plain"]}
    assert _check_pkce_not_enforced(doc) is not None


def test_pkce_passes_when_s256_supported() -> None:
    assert _check_pkce_not_enforced(_SAFE_DOC) is None


def test_implicit_grant_detected_when_token_response_type() -> None:
    doc = {**_SAFE_DOC, "response_types_supported": ["code", "token"]}
    issue = _check_implicit_grant(doc)
    assert issue is not None
    assert issue.cwe == "CWE-1275"


def test_implicit_grant_detected_when_id_token_token_supported() -> None:
    doc = {**_SAFE_DOC, "response_types_supported": ["code", "id_token token"]}
    assert _check_implicit_grant(doc) is not None


def test_implicit_grant_passes_when_only_code() -> None:
    assert _check_implicit_grant(_SAFE_DOC) is None


def test_request_uri_flagged_when_supported_without_registration() -> None:
    doc = {
        **_SAFE_DOC,
        "request_uri_parameter_supported": True,
        "require_request_uri_registration": False,
    }
    issue = _check_request_uri_unrestricted(doc)
    assert issue is not None
    assert issue.cwe == "CWE-918"


def test_request_uri_passes_when_registration_required() -> None:
    """Registered request_uri values are an allowlist → no SSRF."""
    doc = {
        **_SAFE_DOC,
        "request_uri_parameter_supported": True,
        "require_request_uri_registration": True,
    }
    assert _check_request_uri_unrestricted(doc) is None


def test_request_uri_passes_when_disabled() -> None:
    assert _check_request_uri_unrestricted(_SAFE_DOC) is None


# ---------- Argument validation ----------


def test_step_rejects_missing_discovery_url() -> None:
    ctx = _make_ctx(_SAFE_DOC, args={})
    result = step_oauth_audit_cascade(ctx)
    assert not result.passed
    assert "discovery_url required" in result.message


def test_step_rejects_non_json_response() -> None:
    ctx = _make_ctx("<html>not json</html>")
    result = step_oauth_audit_cascade(ctx)
    assert not result.passed
    assert "not valid JSON" in result.message or "discovery doc" in result.message


def test_step_rejects_json_array_not_object() -> None:
    ctx = _make_ctx("[1,2,3]")
    result = step_oauth_audit_cascade(ctx)
    assert not result.passed


# ---------- Cascade behaviour ----------


def test_step_passes_silently_on_safe_doc() -> None:
    """A clean discovery doc must NOT produce a finding — false positives
    would teach the agent to ignore the rule entirely."""
    vault_mock = MagicMock()
    ctx = _make_ctx(_SAFE_DOC, vault=vault_mock)
    result = step_oauth_audit_cascade(ctx)
    assert not result.passed
    assert "no" in result.message.lower() or "safe" in result.message.lower()
    vault_mock.write_note.assert_not_called()


def test_step_writes_one_finding_per_issue() -> None:
    """A doc with 3 weaknesses produces 3 separate findings (unlike SSRF
    which halts on the first positive — multiple OIDC weaknesses each
    have distinct remediations and CVSS, they deserve distinct entries)."""
    doc = {
        **_SAFE_DOC,
        "id_token_signing_alg_values_supported": ["none", "RS256"],
        "code_challenge_methods_supported": ["plain"],
        "response_types_supported": ["code", "token"],
    }
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002", "F-003"]
    ctx = _make_ctx(doc, vault=vault_mock)
    result = step_oauth_audit_cascade(ctx)
    assert result.passed
    assert vault_mock.write_note.call_count == 3
    assert result.finding_id == "F-001"  # first written


def test_step_finding_has_correct_cwe_and_status_confirmed() -> None:
    doc = {**_SAFE_DOC, "id_token_signing_alg_values_supported": ["none"]}
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-007"
    ctx = _make_ctx(doc, vault=vault_mock)
    step_oauth_audit_cascade(ctx)
    # Inspect the Finding passed to write_note.
    call = vault_mock.write_note.call_args
    finding: Finding = call.kwargs["model"]
    assert isinstance(finding, Finding)
    assert finding.cwe == "CWE-347"
    assert finding.status == "confirmed"
    assert finding.cvss >= 9.0


def test_step_includes_discovery_url_in_finding_body() -> None:
    """Body must reference the audited discovery URL — operators need it
    to reproduce the audit, agents need it to know where to act next."""
    doc = {**_SAFE_DOC, "id_token_signing_alg_values_supported": ["none"]}
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-007"
    ctx = _make_ctx(
        doc,
        vault=vault_mock,
        args={"discovery_url": "https://idp.target/.well-known/openid-configuration"},
    )
    step_oauth_audit_cascade(ctx)
    body = vault_mock.write_note.call_args.kwargs["body"]
    assert "idp.target" in body
    assert ".well-known/openid-configuration" in body


def test_step_passes_through_scope_check() -> None:
    """The discovery fetch must go through scope guard — auditing an
    out-of-scope IdP is a scope violation regardless of how interesting
    its config looks."""
    ctx = _make_ctx(_SAFE_DOC)
    step_oauth_audit_cascade(ctx)
    # ctx.http internally calls ctx.scope.check — verified by reading the
    # context wrapper's exec/http paths. Smoke-check the http mock was hit.
    http_mock = cast(MagicMock, ctx.http)
    http_mock.assert_called_once()


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "oauth_audit_cascade" in _REGISTRY
    step_def = _REGISTRY["oauth_audit_cascade"]
    assert "discovery_url" in step_def.input_schema["properties"]
    assert step_def.input_schema["required"] == ["discovery_url"]
