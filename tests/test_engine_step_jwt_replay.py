"""Unit tests for jwt_replay_cascade engine-step.

Active replay companion to the static jwt_audit_cascade. Takes a
captured JWT + a protected endpoint, forges variants, replays, and
confirms verifier behaviour:

  - alg=none forge → if verifier accepts, CWE-347 confirmed critical
  - RS→HS confusion (requires jwks_uri + RS-family token) → if accepted,
    same CWE-347 with the smoking-gun proof.

Baseline (original token) replay is run first to verify the endpoint
+ token actually grant access; otherwise we can't compare.
"""
import base64
import json
from typing import Any
from unittest.mock import MagicMock

import jwt as pyjwt

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.jwt_replay_cascade import (
    _build_alg_none_token,
    _build_hs_confusion_token,
    _is_accepted,
    _jwk_to_pem,
    _resp_status,
    step_jwt_replay_cascade,
)
from hellhound.sandbox import ExecResult


def _b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _make_rs_jwt(
    payload: dict[str, Any] | None = None,
) -> tuple[str, dict[str, Any]]:
    """Produce a real RS256-signed JWT against a freshly-generated key,
    plus the corresponding JWK dict for the jwks_uri mock."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    payload = payload or {"sub": "alice", "exp": 9999999999, "aud": "client-A"}
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_private = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    token = pyjwt.encode(payload, pem_private, algorithm="RS256")
    # Build the JWK dict from the public key for jwks_uri mocking.
    public_numbers = key.public_key().public_numbers()
    n = public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")
    e = public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")
    jwk: dict[str, Any] = {
        "kty": "RSA",
        "kid": "test-key",
        "alg": "RS256",
        "use": "sig",
        "n": _b64url(n),
        "e": _b64url(e),
    }
    return token, jwk


def _make_ctx(
    *,
    http_responses: list[str],
    args: dict[str, Any] | None = None,
    vault: Any = None,
) -> StepContext:
    sandbox = MagicMock()
    sandbox.execute = MagicMock(
        side_effect=[
            ExecResult(stdout=r, stderr="", exit_code=0, truncated=False)
            for r in http_responses
        ]
    )
    ctx = StepContext(
        sandbox=sandbox,
        vault=vault or MagicMock(),
        scope=MagicMock(),
        audit=MagicMock(),
        args=args if args is not None else {
            "jwt": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.sig",
            "verify_endpoint": "https://api.target/me",
        },
    )
    return ctx


# ---------- _build_alg_none_token ----------


def test_alg_none_token_has_three_segments() -> None:
    forged = _build_alg_none_token(
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.RealSigBytes"
    )
    assert forged.count(".") == 2


def test_alg_none_token_has_none_alg_in_header() -> None:
    original = pyjwt.encode({"sub": "alice"}, "secret", algorithm="HS256")
    forged = _build_alg_none_token(original)
    header_b64 = forged.split(".")[0]
    header_b64 += "=" * ((-len(header_b64)) % 4)
    header = json.loads(base64.urlsafe_b64decode(header_b64))
    assert header["alg"].lower() == "none"


def test_alg_none_token_preserves_payload() -> None:
    payload = {"sub": "alice", "role": "user", "exp": 9999999999}
    original = pyjwt.encode(payload, "secret", algorithm="HS256")
    forged = _build_alg_none_token(original)
    payload_b64 = forged.split(".")[1]
    payload_b64 += "=" * ((-len(payload_b64)) % 4)
    decoded = json.loads(base64.urlsafe_b64decode(payload_b64))
    assert decoded == payload


def test_alg_none_token_has_empty_signature() -> None:
    original = pyjwt.encode({"sub": "x"}, "secret", algorithm="HS256")
    forged = _build_alg_none_token(original)
    assert forged.endswith(".")  # empty sig segment


# ---------- _jwk_to_pem + _build_hs_confusion_token ----------


def test_jwk_to_pem_returns_pkcs1_pem_bytes() -> None:
    _, jwk = _make_rs_jwt()
    pem = _jwk_to_pem(jwk)
    assert pem.startswith(b"-----BEGIN ")
    assert b"PUBLIC KEY" in pem
    assert pem.rstrip().endswith(b"-----")


def test_jwk_to_pem_rejects_non_rsa_jwk() -> None:
    import pytest
    bad = {"kty": "EC", "crv": "P-256", "x": "xx", "y": "yy"}
    with pytest.raises(ValueError, match="RSA"):
        _jwk_to_pem(bad)


def test_jwk_to_pem_raises_on_missing_fields() -> None:
    import pytest
    with pytest.raises(ValueError):
        _jwk_to_pem({"kty": "RSA"})


def test_hs_confusion_token_signed_with_pem_as_hmac_secret() -> None:
    """The forge uses HMAC-SHA256 over `header.payload` with the PEM
    bytes as the secret. pyjwt 2.x refuses to use PEM as HMAC secret
    (it's the very attack we're demonstrating), so we recompute the
    signature with stdlib hmac and assert byte-equality."""
    import hashlib as _hashlib
    import hmac as _hmac
    original, jwk = _make_rs_jwt()
    pem = _jwk_to_pem(jwk)
    forged = _build_hs_confusion_token(original, pem)
    h, p, s = forged.split(".")
    signing_input = f"{h}.{p}".encode()
    expected_sig = _hmac.new(pem, signing_input, _hashlib.sha256).digest()
    expected_b64 = base64.urlsafe_b64encode(expected_sig).rstrip(b"=").decode()
    assert s == expected_b64
    # Payload preserved through the forge.
    payload_b64 = p + "=" * ((-len(p)) % 4)
    payload = json.loads(base64.urlsafe_b64decode(payload_b64))
    assert payload.get("sub") == "alice"


def test_hs_confusion_token_advertises_hs_in_header() -> None:
    original, jwk = _make_rs_jwt()
    pem = _jwk_to_pem(jwk)
    forged = _build_hs_confusion_token(original, pem)
    header_b64 = forged.split(".")[0]
    header_b64 += "=" * ((-len(header_b64)) % 4)
    header = json.loads(base64.urlsafe_b64decode(header_b64))
    assert header["alg"].upper() == "HS256"


# ---------- HTTP helpers ----------


def test_resp_status_pulls_first_line() -> None:
    assert _resp_status("HTTP/1.1 200 OK\r\n\r\nbody") == 200
    assert _resp_status("HTTP/2 401 Unauthorized\r\n\r\nx") == 401


def test_resp_status_returns_none_on_garbage() -> None:
    assert _resp_status("") is None
    assert _resp_status("nope") is None


def test_is_accepted_treats_2xx_3xx_as_accepted() -> None:
    assert _is_accepted(200) is True
    assert _is_accepted(204) is True
    assert _is_accepted(301) is True
    assert _is_accepted(302) is True


def test_is_accepted_treats_4xx_5xx_as_rejected() -> None:
    assert _is_accepted(401) is False
    assert _is_accepted(403) is False
    assert _is_accepted(500) is False


def test_is_accepted_none_is_inconclusive() -> None:
    assert _is_accepted(None) is False


# ---------- Argument validation ----------


def test_step_rejects_missing_jwt() -> None:
    ctx = _make_ctx(http_responses=[], args={"verify_endpoint": "https://x/"})
    result = step_jwt_replay_cascade(ctx)
    assert not result.passed
    assert "jwt required" in result.message


def test_step_rejects_missing_verify_endpoint() -> None:
    ctx = _make_ctx(http_responses=[], args={"jwt": "x.y.z"})
    result = step_jwt_replay_cascade(ctx)
    assert not result.passed
    assert "verify_endpoint required" in result.message


def test_step_rejects_malformed_jwt() -> None:
    ctx = _make_ctx(
        http_responses=[],
        args={"jwt": "garbage", "verify_endpoint": "https://x/"},
    )
    result = step_jwt_replay_cascade(ctx)
    assert not result.passed


# ---------- Cascade behaviour ----------


def test_step_aborts_when_baseline_is_rejected() -> None:
    """If the original token is itself rejected (expired, revoked,
    wrong endpoint), we can't compare anything meaningfully — skip
    with a clear message rather than producing noise."""
    original = pyjwt.encode({"sub": "x"}, "secret", algorithm="HS256")
    ctx = _make_ctx(
        http_responses=["HTTP/1.1 401 Unauthorized\r\n\r\n"],
        args={"jwt": original, "verify_endpoint": "https://api/me"},
    )
    result = step_jwt_replay_cascade(ctx)
    assert not result.passed
    assert "baseline" in result.message.lower()


def test_step_writes_alg_none_finding_when_forge_accepted() -> None:
    """Baseline 200 + alg=none forge 200 → CRITICAL: verifier accepts
    unsigned tokens. The smoking-gun confirmation of the static
    finding."""
    original = pyjwt.encode({"sub": "alice"}, "secret", algorithm="HS256")
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(
        http_responses=[
            "HTTP/1.1 200 OK\r\n\r\n{\"user\":\"alice\"}",  # baseline
            "HTTP/1.1 200 OK\r\n\r\n{\"user\":\"alice\"}",  # alg=none accepted
        ],
        args={"jwt": original, "verify_endpoint": "https://api/me"},
        vault=vault_mock,
    )
    result = step_jwt_replay_cascade(ctx)
    assert result.passed
    vault_mock.write_note.assert_called()
    finding = vault_mock.write_note.call_args.kwargs["model"]
    assert finding.cwe == "CWE-347"
    assert finding.cvss >= 9.0
    assert finding.status == "confirmed"


def test_step_writes_no_finding_when_alg_none_rejected() -> None:
    """Verifier correctly rejected the alg=none forge — no finding."""
    original = pyjwt.encode({"sub": "alice"}, "secret", algorithm="HS256")
    vault_mock = MagicMock()
    ctx = _make_ctx(
        http_responses=[
            "HTTP/1.1 200 OK\r\n\r\n{\"user\":\"alice\"}",  # baseline
            "HTTP/1.1 401 Unauthorized\r\n\r\n",  # alg=none rejected
        ],
        args={"jwt": original, "verify_endpoint": "https://api/me"},
        vault=vault_mock,
    )
    result = step_jwt_replay_cascade(ctx)
    assert not result.passed
    vault_mock.write_note.assert_not_called()


def test_step_skips_rs_hs_confusion_without_jwks_uri() -> None:
    """RS→HS forge requires the IdP's public key — skip when caller
    didn't provide jwks_uri. Output mentions skipping."""
    # Hand-craft a JWT with alg=RS256 in the header (no real signature
    # needed — the cascade only inspects the header alg field to decide
    # whether to attempt the RS→HS probe).
    header_b64 = _b64url(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload_b64 = _b64url(json.dumps({"sub": "alice"}).encode())
    original = f"{header_b64}.{payload_b64}.fake-sig"
    vault_mock = MagicMock()
    ctx = _make_ctx(
        http_responses=[
            "HTTP/1.1 200 OK\r\n\r\nok",  # baseline accepted
            "HTTP/1.1 401\r\n\r\n",  # alg=none rejected
        ],
        args={"jwt": original, "verify_endpoint": "https://api/me"},
        vault=vault_mock,
    )
    result = step_jwt_replay_cascade(ctx)
    # No finding (alg=none rejected, no jwks_uri to try RS→HS) — message
    # mentions skipping.
    assert not result.passed
    assert "jwks_uri" in result.message
    vault_mock.write_note.assert_not_called()


def test_step_rs_hs_confusion_fires_when_jwks_returns_rsa_key() -> None:
    """End-to-end: real RS256 token + JWKS endpoint returning the
    matching public key → forge HS256-with-PEM token → replay → if
    accepted, write CRITICAL confusion finding."""
    original, jwk = _make_rs_jwt({"sub": "alice", "exp": 9999999999})
    jwks_body = json.dumps({"keys": [jwk]})
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(
        http_responses=[
            "HTTP/1.1 200 OK\r\n\r\nok",                          # baseline
            "HTTP/1.1 401\r\n\r\n",                               # alg=none rejected
            f"HTTP/1.1 200 OK\r\n\r\n{jwks_body}",                # jwks fetch
            "HTTP/1.1 200 OK\r\n\r\n{\"user\":\"alice\"}",        # HS256 forge accepted
        ],
        args={
            "jwt": original,
            "verify_endpoint": "https://api/me",
            "jwks_uri": "https://idp/.well-known/jwks.json",
        },
        vault=vault_mock,
    )
    result = step_jwt_replay_cascade(ctx)
    assert result.passed
    finding = vault_mock.write_note.call_args.kwargs["model"]
    assert finding.cwe == "CWE-347"
    assert finding.cvss >= 8.0


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "jwt_replay_cascade" in _REGISTRY
    schema = _REGISTRY["jwt_replay_cascade"].input_schema
    assert "jwt" in schema["properties"]
    assert "verify_endpoint" in schema["properties"]
    assert set(schema["required"]) == {"jwt", "verify_endpoint"}
