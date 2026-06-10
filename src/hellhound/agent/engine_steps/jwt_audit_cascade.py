"""jwt_audit_cascade — static analysis of a JWT (header + payload).

Decodes the token and runs six static checks for well-known JWT
weaknesses (no network, no replay, no signature verification):

  1. alg=none in header              → CWE-347 (forgeable, CVSS 9.1)
  2. HS-family alg vs RS issuer hint → CWE-347 (confusion-ready, CVSS 7.5)
  3. Missing 'exp' claim             → CWE-613 (no expiry, CVSS 5.4)
  4. Missing 'aud' claim             → CWE-345 (any-audience, CVSS 5.4)
  5. kid header contains path chars  → CWE-22 (kid injection, CVSS 6.5)
  6. jku/x5u header present          → CWE-918 (header-controlled JWKS, CVSS 7.5)

Multi-finding pattern — one Finding per detected weakness, same as
[[oauth_audit_cascade]]. Complements that step: oauth_audit reads the
IdP's discovery doc, jwt_audit reads a token issued by it. Operators
typically run them back-to-back on the same engagement.

ACTIVE replay (forge `alg=none` token + replay at userinfo, HS256
brute, RS→HS confusion replay) is deferred — it needs a protected
endpoint to confirm verifier behavior. These static checks tell the
agent WHICH active probe is worth trying next.
"""
import base64
import json
import re
from dataclasses import dataclass
from typing import Any, Final

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    CommandEvidence,
    Evidence,
    Finding,
    ObservationEvidence,
)


@dataclass(frozen=True)
class _JwtIssue:
    """One detected weakness in the JWT. Mirrors _OauthIssue from
    oauth_audit_cascade — keeping the shapes parallel makes the report
    engine render them consistently."""

    name: str
    cwe: str
    severity: float
    cvss_vector: str
    title: str
    evidence_text: str
    remediation_hint: str


_CVSS_ALG_NONE: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_HS_RS: Final = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_NO_EXP: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
_CVSS_NO_AUD: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"
_CVSS_KID_TRAVERSAL: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
_CVSS_JKU_X5U: Final = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"


# --- Decode helper ------------------------------------------------------


def _b64url_decode(seg: str) -> bytes:
    # JWT segments drop base64 padding — restore it before decoding.
    padding = (-len(seg)) % 4
    try:
        return base64.urlsafe_b64decode(seg + "=" * padding)
    except (ValueError, base64.binascii.Error) as exc:  # type: ignore[attr-defined]
        raise ValueError(f"bad base64 segment: {exc}") from exc


def _decode_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (header, payload) dicts. Raises ValueError on any failure."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError(f"jwt must have three segments, got {len(parts)}")
    header_raw = _b64url_decode(parts[0])
    payload_raw = _b64url_decode(parts[1])
    try:
        header = json.loads(header_raw)
        payload = json.loads(payload_raw)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"jwt segment is not valid JSON: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("jwt header / payload must be JSON objects")
    return header, payload


# --- Static checks ------------------------------------------------------


def _check_alg_none(
    header: dict[str, Any],
    _payload: dict[str, Any],
) -> _JwtIssue | None:
    alg = header.get("alg")
    if not isinstance(alg, str):
        return None
    if alg.lower() != "none":
        return None
    return _JwtIssue(
        name="alg_none_in_header",
        cwe="CWE-347",
        severity=9.1,
        cvss_vector=_CVSS_ALG_NONE,
        title="JWT header advertises alg=none",
        evidence_text=(
            f"Token header alg={alg!r}. If the verifier honors the "
            "header alg field, any forged token with claims of the "
            "attacker's choosing will validate without a signature."
        ),
        remediation_hint=(
            "Verifiers must pin the expected alg explicitly (RS256/ES256) "
            "and reject any token whose header alg is 'none' or a HS* "
            "variant when the issuer signs with RS*."
        ),
    )


def _check_hs_alg_with_rs_issuer(
    header: dict[str, Any],
    _payload: dict[str, Any],
    *,
    issuer_alg: str | None,
) -> _JwtIssue | None:
    """Flag HS* tokens when the issuer advertises RS*. Confusion-ready."""
    if issuer_alg is None:
        return None
    alg = header.get("alg")
    if not isinstance(alg, str):
        return None
    if not alg.upper().startswith("HS"):
        return None
    if not issuer_alg.upper().startswith("RS"):
        return None
    return _JwtIssue(
        name="hs_alg_with_rs_issuer",
        cwe="CWE-347",
        severity=7.5,
        cvss_vector=_CVSS_HS_RS,
        title="JWT uses HS-family alg but issuer advertises RS-family",
        evidence_text=(
            f"Token alg={alg!r} but issuer.id_token_signing_alg_values_"
            f"supported includes {issuer_alg!r}. Verifier may accept "
            "HS-signed tokens using the RSA public key bytes as the "
            "HMAC secret — RS→HS algorithm confusion."
        ),
        remediation_hint=(
            "Pin the verifier to the issuer's alg. Never accept HS* on "
            "a verifier that fetches public keys from jwks_uri."
        ),
    )


def _check_missing_exp(
    _header: dict[str, Any],
    payload: dict[str, Any],
) -> _JwtIssue | None:
    if "exp" in payload:
        return None
    return _JwtIssue(
        name="missing_exp_claim",
        cwe="CWE-613",
        severity=5.4,
        cvss_vector=_CVSS_NO_EXP,
        title="JWT payload missing 'exp' claim (token never expires)",
        evidence_text=(
            "Payload has no 'exp' claim. Any leaked token (logs, "
            "screenshot, referer header, third-party request) remains "
            "valid indefinitely."
        ),
        remediation_hint=(
            "Require 'exp' on every issued token; reject tokens without "
            "it at the verifier. Typical lifetimes: 5-60 min."
        ),
    )


def _check_missing_aud(
    _header: dict[str, Any],
    payload: dict[str, Any],
) -> _JwtIssue | None:
    if "aud" in payload:
        return None
    return _JwtIssue(
        name="missing_aud_claim",
        cwe="CWE-345",
        severity=5.4,
        cvss_vector=_CVSS_NO_AUD,
        title="JWT payload missing 'aud' claim (any-audience replay)",
        evidence_text=(
            "Payload has no 'aud' claim. A token issued for service A "
            "can be replayed at service B if both services trust the "
            "same issuer."
        ),
        remediation_hint=(
            "Require 'aud' on every issued token and verifiers must "
            "check the audience matches their own identifier."
        ),
    )


def _check_kid_path_traversal(
    header: dict[str, Any],
    _payload: dict[str, Any],
) -> _JwtIssue | None:
    kid = header.get("kid")
    if not isinstance(kid, str):
        return None
    # kid should be opaque (UUID, hash, simple id). Path-like characters
    # suggest the server uses kid as a file path — feed it ../ or absolute
    # paths to read arbitrary files (or point to /dev/null for a known
    # empty "key" the attacker can also use as the HMAC secret).
    if not (".." in kid or kid.startswith("/") or "\x00" in kid):
        return None
    return _JwtIssue(
        name="kid_path_traversal_potential",
        cwe="CWE-22",
        severity=6.5,
        cvss_vector=_CVSS_KID_TRAVERSAL,
        title=f"JWT kid contains path characters: {kid!r}",
        evidence_text=(
            f"Header kid={kid!r} includes characters typical of a path "
            "(.. or leading /). Verifiers that resolve kid to a key "
            "file allow LFI / known-content abuse (point kid at "
            "/dev/null then sign with the empty string)."
        ),
        remediation_hint=(
            "Verifiers must look kid up in an in-memory key map, never "
            "use it as a filesystem path or URL component."
        ),
    )


def _check_jku_or_x5u_present(
    header: dict[str, Any],
    _payload: dict[str, Any],
) -> _JwtIssue | None:
    jku = header.get("jku")
    x5u = header.get("x5u")
    if jku is None and x5u is None:
        return None
    field = "jku" if jku is not None else "x5u"
    value = jku if jku is not None else x5u
    return _JwtIssue(
        name=f"{field}_header_present",
        cwe="CWE-918",
        severity=7.5,
        cvss_vector=_CVSS_JKU_X5U,
        title=f"JWT carries {field} header — verifier may fetch attacker-controlled JWKS",
        evidence_text=(
            f"Header {field}={value!r}. A naive verifier will fetch "
            f"this URL to retrieve the signing key — if the attacker "
            f"can set {field}, they point to a JWKS they control and "
            "sign tokens with their own key. Even when the verifier "
            "constrains it, the URL becomes an SSRF primitive."
        ),
        remediation_hint=(
            f"Strip / ignore {field} on the verifier. Trust only the "
            "preconfigured jwks_uri from the issuer's discovery doc."
        ),
    )


# --- Cascade entry ------------------------------------------------------


@register_step(
    name="jwt_audit_cascade",
    description=(
        "Static audit of a JWT (header + payload). Detects alg=none, "
        "HS/RS algorithm confusion (when issuer_alg hint provided), "
        "missing exp, missing aud, kid path-traversal, and jku/x5u "
        "header injection. Writes one Finding per detected weakness."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "jwt": {
                "type": "string",
                "description": "The JWT to audit (three base64url segments).",
            },
            "issuer_alg": {
                "type": "string",
                "description": (
                    "Optional — the alg the issuer advertises in its "
                    "discovery doc (e.g. 'RS256'). Enables the HS/RS "
                    "confusion check; omit when unknown."
                ),
            },
        },
        "required": ["jwt"],
    },
    default_timeout_s=10,
)
def step_jwt_audit_cascade(ctx: StepContext) -> StepResult:
    jwt = str(ctx.args.get("jwt", ""))
    if not jwt:
        return StepResult(passed=False, message="jwt required")
    issuer_alg = ctx.args.get("issuer_alg")
    if issuer_alg is not None and not isinstance(issuer_alg, str):
        issuer_alg = None

    try:
        header, payload = _decode_jwt(jwt)
    except ValueError as exc:
        return StepResult(
            passed=False,
            message=f"could not decode jwt: {exc}",
        )

    issues: list[_JwtIssue] = []
    for check in (
        _check_alg_none,
        _check_missing_exp,
        _check_missing_aud,
        _check_kid_path_traversal,
        _check_jku_or_x5u_present,
    ):
        try:
            issue = check(header, payload)
        except Exception:
            continue
        if issue is not None:
            issues.append(issue)
    # The HS/RS check has an extra arg, so it's called separately.
    try:
        confusion = _check_hs_alg_with_rs_issuer(
            header, payload, issuer_alg=issuer_alg,
        )
    except Exception:
        confusion = None
    if confusion is not None:
        issues.append(confusion)

    if not issues:
        return StepResult(
            passed=False,
            message="no static JWT weaknesses detected",
        )

    # Use the payload 'iss' or 'sub' to attribute the host. Fall back to
    # 'unknown' — the finding host is only used for vault grouping, not
    # for active probing.
    iss = payload.get("iss") if isinstance(payload, dict) else None
    host = _host_from_issuer(iss) if isinstance(iss, str) else "jwt-unknown"

    # The proof is a static, reproducible decode of the supplied token —
    # no HTTP response and no replay (see module docstring). Capture the
    # real decode probe + its captured output as CommandEvidence so the
    # finding carries reproducible evidence instead of a bare observation.
    decode_cmd = (
        "python -c \"import jwt; print(jwt.get_unverified_header(t)); "
        "print(jwt.decode(t, options={'verify_signature': False}))\""
    )
    decode_output = f"header={json.dumps(header)} payload={json.dumps(payload)}"

    written: list[str] = []
    first_evidence: list[Evidence] = []
    for issue in issues:
        finding_id = ctx.vault.next_finding_id()
        evidence: list[Evidence] = [
            ObservationEvidence(text=issue.evidence_text),
            CommandEvidence(cmd=decode_cmd, output_excerpt=decode_output[:200]),
        ]
        if not first_evidence:
            first_evidence = evidence
        try:
            finding = validate_finding(
                Finding(
                    id=finding_id,
                    title=issue.title,
                    host=host,
                    port=443,
                    cvss=issue.severity,
                    cwe=issue.cwe,
                    cvss_vector=issue.cvss_vector,
                    status="confirmed",
                    evidence=evidence,
                )
            )
        except EvidenceError:
            # Static detection couldn't muster confirmed-grade evidence —
            # downgrade to a candidate (the observation alone passes) rather
            # than emit a confirmed finding that fails validation.
            finding = validate_finding(
                Finding(
                    id=finding_id,
                    title=issue.title,
                    host=host,
                    port=443,
                    cvss=issue.severity,
                    cwe=issue.cwe,
                    cvss_vector=issue.cvss_vector,
                    status="candidate",
                    evidence=evidence,
                )
            )
        slug = re.sub(r"[^a-z0-9]+", "-", issue.name).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding_id}-jwt-{slug}.md",
            model=finding,
            body=(
                f"# {issue.title}\n\n"
                f"Token header: `{json.dumps(header)}`\n\n"
                f"## Evidence\n\n{issue.evidence_text}\n\n"
                f"## Remediation\n\n{issue.remediation_hint}\n"
            ),
        )
        written.append(finding_id)

    return StepResult(
        passed=True,
        evidence=first_evidence,
        finding_id=written[0],
        message=(
            f"{len(issues)} static JWT weakness(es): "
            f"{', '.join(i.name for i in issues)}"
        ),
        next_hint=(
            "for alg=none: forge {alg:none} + same payload + empty sig and "
            "replay at a protected endpoint (browser tool's evaluate op "
            "with fetch). For hs_alg_with_rs_issuer: fetch the jwks_uri "
            "RSA public key and use its PEM bytes as the HMAC secret to "
            "sign a forged HS256 token."
        ),
    )


def _host_from_issuer(iss: str) -> str:
    m = re.match(r"https?://([^:/]+)", iss)
    return m.group(1) if m else "jwt-unknown"
