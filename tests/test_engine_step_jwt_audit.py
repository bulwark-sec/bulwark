"""Unit tests for jwt_audit_cascade engine-step.

Static analysis of a JWT (header + payload) — no network, no replay,
no cryptography. Six checks:

  1. alg=none in header              → CWE-347, critical
  2. HS-family alg with RS issuer    → CWE-347, high (confusion-ready)
  3. Missing 'exp' claim             → CWE-613, medium
  4. Missing 'aud' claim             → CWE-345, medium
  5. kid header contains path chars  → CWE-22, medium
  6. jku/x5u header present          → CWE-918, high
"""
import base64
import json
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.jwt_audit_cascade import (
    _check_alg_none,
    _check_hs_alg_with_rs_issuer,
    _check_jku_or_x5u_present,
    _check_kid_path_traversal,
    _check_missing_aud,
    _check_missing_exp,
    _decode_jwt,
    step_jwt_audit_cascade,
)
from hellhound.vault.schema import Finding


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _forge_jwt(header: dict[str, Any], payload: dict[str, Any], sig: str = "x") -> str:
    h = _b64url(json.dumps(header).encode())
    p = _b64url(json.dumps(payload).encode())
    return f"{h}.{p}.{sig}"


# Baseline well-formed token — RS256, exp + aud present, no kid, no jku.
_GOOD_HEADER = {"alg": "RS256", "typ": "JWT"}
_GOOD_PAYLOAD = {
    "sub": "alice", "iss": "https://idp.example/",
    "aud": "client-A", "exp": 9999999999,
}


def _make_ctx(jwt: str, **overrides: Any) -> StepContext:
    sandbox = MagicMock()
    args = {"jwt": jwt}
    args.update(overrides.pop("extra_args", {}))
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop("args", args),
    )
    return ctx


# ---------- Decode helper ----------


def test_decode_jwt_returns_header_and_payload() -> None:
    token = _forge_jwt(_GOOD_HEADER, _GOOD_PAYLOAD)
    h, p = _decode_jwt(token)
    assert h == _GOOD_HEADER
    assert p == _GOOD_PAYLOAD


def test_decode_jwt_raises_on_wrong_segment_count() -> None:
    import pytest
    with pytest.raises(ValueError, match="three"):
        _decode_jwt("only.two")


def test_decode_jwt_raises_on_bad_base64() -> None:
    import pytest
    with pytest.raises(ValueError):
        _decode_jwt("!!!.!!!.sig")


def test_decode_jwt_raises_on_non_json_header() -> None:
    import pytest
    bad = f"{_b64url(b'not json')}.{_b64url(b'{}')}.sig"
    with pytest.raises(ValueError):
        _decode_jwt(bad)


# ---------- Individual checks ----------


def test_alg_none_flagged_when_header_alg_is_none() -> None:
    h = {"alg": "none", "typ": "JWT"}
    issue = _check_alg_none(h, _GOOD_PAYLOAD)
    assert issue is not None
    assert issue.cwe == "CWE-347"
    assert issue.severity >= 9.0


def test_alg_none_flagged_case_insensitively() -> None:
    """JWT libraries differ on case sensitivity; flag any variant."""
    for variant in ("none", "None", "NONE", "nOnE"):
        issue = _check_alg_none({"alg": variant}, _GOOD_PAYLOAD)
        assert issue is not None, variant


def test_alg_none_not_flagged_for_rs256() -> None:
    assert _check_alg_none(_GOOD_HEADER, _GOOD_PAYLOAD) is None


def test_hs_alg_with_rs_issuer_flagged() -> None:
    h = {"alg": "HS256", "typ": "JWT"}
    issue = _check_hs_alg_with_rs_issuer(h, _GOOD_PAYLOAD, issuer_alg="RS256")
    assert issue is not None
    assert issue.cwe == "CWE-347"


def test_hs_alg_skipped_without_issuer_hint() -> None:
    """Without knowing what the IdP advertises, we can't claim confusion
    — skip rather than report a vague suspicion."""
    h = {"alg": "HS256"}
    assert _check_hs_alg_with_rs_issuer(h, _GOOD_PAYLOAD, issuer_alg=None) is None


def test_hs_alg_skipped_when_issuer_matches() -> None:
    h = {"alg": "HS256"}
    assert _check_hs_alg_with_rs_issuer(h, _GOOD_PAYLOAD, issuer_alg="HS256") is None


def test_missing_exp_flagged() -> None:
    payload = {k: v for k, v in _GOOD_PAYLOAD.items() if k != "exp"}
    issue = _check_missing_exp(_GOOD_HEADER, payload)
    assert issue is not None
    assert issue.cwe == "CWE-613"


def test_missing_exp_not_flagged_when_present() -> None:
    assert _check_missing_exp(_GOOD_HEADER, _GOOD_PAYLOAD) is None


def test_missing_aud_flagged() -> None:
    payload = {k: v for k, v in _GOOD_PAYLOAD.items() if k != "aud"}
    issue = _check_missing_aud(_GOOD_HEADER, payload)
    assert issue is not None
    assert issue.cwe == "CWE-345"


def test_missing_aud_not_flagged_when_present() -> None:
    assert _check_missing_aud(_GOOD_HEADER, _GOOD_PAYLOAD) is None


def test_kid_path_traversal_flagged_for_dotdot() -> None:
    h = {"alg": "RS256", "kid": "../../../../dev/null"}
    issue = _check_kid_path_traversal(h, _GOOD_PAYLOAD)
    assert issue is not None
    assert issue.cwe == "CWE-22"


def test_kid_path_traversal_flagged_for_absolute_path() -> None:
    h = {"alg": "RS256", "kid": "/etc/passwd"}
    assert _check_kid_path_traversal(h, _GOOD_PAYLOAD) is not None


def test_kid_path_traversal_not_flagged_for_uuid() -> None:
    h = {"alg": "RS256", "kid": "11111111-2222-3333-4444-555555555555"}
    assert _check_kid_path_traversal(h, _GOOD_PAYLOAD) is None


def test_kid_path_traversal_not_flagged_when_kid_absent() -> None:
    assert _check_kid_path_traversal(_GOOD_HEADER, _GOOD_PAYLOAD) is None


def test_jku_present_flagged() -> None:
    h = {"alg": "RS256", "jku": "https://attacker.test/jwks.json"}
    issue = _check_jku_or_x5u_present(h, _GOOD_PAYLOAD)
    assert issue is not None
    assert issue.cwe == "CWE-918"


def test_x5u_present_flagged() -> None:
    h = {"alg": "RS256", "x5u": "https://attacker.test/cert.pem"}
    issue = _check_jku_or_x5u_present(h, _GOOD_PAYLOAD)
    assert issue is not None


def test_jku_x5u_not_flagged_when_absent() -> None:
    assert _check_jku_or_x5u_present(_GOOD_HEADER, _GOOD_PAYLOAD) is None


# ---------- Argument validation ----------


def test_step_rejects_missing_jwt() -> None:
    ctx = _make_ctx("", args={})
    result = step_jwt_audit_cascade(ctx)
    assert not result.passed
    assert "jwt required" in result.message


def test_step_rejects_malformed_jwt() -> None:
    ctx = _make_ctx("not.a.jwt-because-base64-broken@@@")
    result = step_jwt_audit_cascade(ctx)
    assert not result.passed
    assert "decode" in result.message.lower() or "parse" in result.message.lower()


# ---------- Cascade behaviour ----------


def test_step_passes_silently_on_clean_token() -> None:
    token = _forge_jwt(_GOOD_HEADER, _GOOD_PAYLOAD)
    vault_mock = MagicMock()
    ctx = _make_ctx(token, vault=vault_mock)
    result = step_jwt_audit_cascade(ctx)
    assert not result.passed
    vault_mock.write_note.assert_not_called()


def test_step_writes_one_finding_per_issue() -> None:
    """An evil token with 3 distinct problems → 3 separate findings."""
    bad_header = {"alg": "none", "kid": "../../etc/passwd"}
    bad_payload = {"sub": "alice"}  # no exp, no aud
    token = _forge_jwt(bad_header, bad_payload)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = [f"F-{i:03d}" for i in range(1, 10)]
    ctx = _make_ctx(token, vault=vault_mock)
    result = step_jwt_audit_cascade(ctx)
    assert result.passed
    # 4 issues: alg=none, missing exp, missing aud, kid path traversal.
    assert vault_mock.write_note.call_count == 4


def test_step_finding_status_is_confirmed() -> None:
    bad_header = {"alg": "none"}
    token = _forge_jwt(bad_header, _GOOD_PAYLOAD)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(token, vault=vault_mock)
    step_jwt_audit_cascade(ctx)
    call = vault_mock.write_note.call_args
    finding: Finding = call.kwargs["model"]
    assert finding.status == "confirmed"
    assert finding.cwe == "CWE-347"


def test_step_uses_issuer_alg_hint_when_provided() -> None:
    """If the operator provides the issuer's advertised alg, the
    HS-with-RS-issuer check can fire — otherwise it stays silent."""
    bad_header = {"alg": "HS256"}
    token = _forge_jwt(bad_header, _GOOD_PAYLOAD)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = [f"F-{i:03d}" for i in range(1, 10)]
    ctx = _make_ctx(
        token,
        vault=vault_mock,
        args={"jwt": token, "issuer_alg": "RS256"},
    )
    result = step_jwt_audit_cascade(ctx)
    assert result.passed
    # confusion finding should be among the writes
    titles = [
        c.kwargs["model"].title for c in vault_mock.write_note.call_args_list
    ]
    assert any("confusion" in t.lower() or "HS" in t for t in titles)


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "jwt_audit_cascade" in _REGISTRY
    step_def = _REGISTRY["jwt_audit_cascade"]
    assert "jwt" in step_def.input_schema["properties"]
    assert step_def.input_schema["required"] == ["jwt"]
