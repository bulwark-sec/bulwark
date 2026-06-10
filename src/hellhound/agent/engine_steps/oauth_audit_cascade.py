"""oauth_audit_cascade — passive audit of an OIDC/OAuth2 discovery doc.

Fetches `.well-known/openid-configuration` (or any operator-supplied URL),
parses the JSON, and runs five static checks for well-known OIDC/OAuth2
weaknesses:

  1. alg=none allowed for id_token         → CWE-347 (sig bypass, CVSS 9.1)
  2. RS+HS supported together              → CWE-347 (key confusion, CVSS 7.5)
  3. PKCE not enforced                     → CWE-352 (code interception, CVSS 5.4)
  4. Implicit grant enabled                → CWE-1275 (token in URL frag, CVSS 5.4)
  5. request_uri_parameter unrestricted    → CWE-918 (SSRF via OIDC, CVSS 6.5)

Multi-finding pattern: every detected issue produces its OWN Finding
with its OWN CWE + CVSS. That's the opposite of the SSRF cascade's
"first positive halts" — OIDC weaknesses have distinct remediations
(allow-list redirect_uris vs. drop alg=none vs. require PKCE…) so they
must surface as distinct entries for the report engine to render
remediation per-finding.

ACTIVE checks (forging an alg=none token and replaying it at the
userinfo endpoint, brute-forcing weak HMAC secrets, RS→HS confusion
replay) are deferred — they require a known client_id + a protected
endpoint to replay against. See [[jwt_audit_cascade]] for the
token-level static checks that complement this discovery-doc audit.
"""
import json
import re
from dataclasses import dataclass
from typing import Any, Final

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import (
    EvidenceError,
    http_status_from,
    validate_finding,
)
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    Evidence,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
)


@dataclass(frozen=True)
class _OauthIssue:
    """One detected weakness in the discovery doc.

    `severity` is the per-issue CVSS; the cascade writes one Finding per
    issue with this score so the report ranks them individually.
    """

    name: str
    cwe: str
    severity: float
    cvss_vector: str
    title: str
    evidence_text: str
    remediation_hint: str


# CVSS vectors per issue family — kept here so changes stay in one place.
_CVSS_ALG_NONE: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_RS_HS: Final = "AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N"
_CVSS_PKCE: Final = "AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"
_CVSS_IMPLICIT: Final = "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N"
_CVSS_REQUEST_URI: Final = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


# --- Static check helpers (pure logic, no I/O) --------------------------


def _check_alg_none(doc: dict[str, Any]) -> _OauthIssue | None:
    algs = doc.get("id_token_signing_alg_values_supported")
    if not isinstance(algs, list):
        return None
    if "none" not in algs:
        return None
    return _OauthIssue(
        name="alg_none_allowed",
        cwe="CWE-347",
        severity=9.1,
        cvss_vector=_CVSS_ALG_NONE,
        title="OIDC IdP advertises 'alg=none' for id_token signing",
        evidence_text=(
            "id_token_signing_alg_values_supported includes 'none': "
            f"{algs}. An attacker can forge an unsigned id_token with "
            "any claims and most JWT libraries will accept it without "
            "verification."
        ),
        remediation_hint=(
            "Remove 'none' from id_token_signing_alg_values_supported "
            "and reject any incoming token whose header alg is not in "
            "the allow-list (RS256 / ES256 typically)."
        ),
    )


def _check_rs_hs_confusion(doc: dict[str, Any]) -> _OauthIssue | None:
    algs = doc.get("id_token_signing_alg_values_supported")
    if not isinstance(algs, list):
        return None
    has_rs = any(a.startswith("RS") for a in algs if isinstance(a, str))
    has_hs = any(a.startswith("HS") for a in algs if isinstance(a, str))
    if not (has_rs and has_hs):
        return None
    # Without a published jwks_uri the attacker has no public key to
    # repurpose as HMAC secret — confusion attack is moot.
    if not doc.get("jwks_uri"):
        return None
    return _OauthIssue(
        name="rs_hs_confusion_possible",
        cwe="CWE-347",
        severity=7.5,
        cvss_vector=_CVSS_RS_HS,
        title="OIDC IdP supports both RS* and HS* — algorithm confusion possible",
        evidence_text=(
            f"Supported algs include RS-family AND HS-family: {algs}. "
            f"With jwks_uri published ({doc.get('jwks_uri')}), an "
            "attacker can fetch the RSA public key, use its PEM bytes "
            "as the HMAC secret, sign a forged token with HS256, and "
            "RS-validating verifiers that accept HS256 will treat it "
            "as authentic."
        ),
        remediation_hint=(
            "Restrict id_token_signing_alg_values_supported to a single "
            "asymmetric family (RS256 or ES256). Server-side verifiers "
            "must pin the expected alg explicitly, not trust the header."
        ),
    )


def _check_pkce_not_enforced(doc: dict[str, Any]) -> _OauthIssue | None:
    methods = doc.get("code_challenge_methods_supported")
    if methods is None:
        return _OauthIssue(
            name="pkce_not_enforced",
            cwe="CWE-352",
            severity=5.4,
            cvss_vector=_CVSS_PKCE,
            title="PKCE not advertised by OIDC IdP",
            evidence_text=(
                "code_challenge_methods_supported is missing — public "
                "clients (mobile, SPA) cannot prove they initiated the "
                "auth-code flow, so an intercepted code is replayable."
            ),
            remediation_hint=(
                "Add code_challenge_methods_supported=['S256'] and "
                "REQUIRE PKCE for public clients server-side."
            ),
        )
    if not isinstance(methods, list) or "S256" not in methods:
        return _OauthIssue(
            name="pkce_not_enforced",
            cwe="CWE-352",
            severity=5.4,
            cvss_vector=_CVSS_PKCE,
            title="OIDC IdP missing S256 PKCE method",
            evidence_text=(
                f"code_challenge_methods_supported={methods} does not "
                "include 'S256'. 'plain' PKCE provides no integrity — "
                "S256 is the only meaningful method."
            ),
            remediation_hint=(
                "Advertise S256 and reject plain at the token endpoint. "
                "Public clients should be rejected without S256 entirely."
            ),
        )
    return None


def _check_implicit_grant(doc: dict[str, Any]) -> _OauthIssue | None:
    types = doc.get("response_types_supported")
    if not isinstance(types, list):
        return None
    # Any response_type containing 'token' (without 'code' alone) returns
    # an access_token directly in the URL fragment — leaky, replayable,
    # and deprecated by the OAuth2 BCP since 2020.
    for t in types:
        if not isinstance(t, str):
            continue
        parts = set(t.split())
        if "token" in parts:
            return _OauthIssue(
                name="implicit_grant_enabled",
                cwe="CWE-1275",
                severity=5.4,
                cvss_vector=_CVSS_IMPLICIT,
                title="OIDC IdP allows implicit grant (token in URL fragment)",
                evidence_text=(
                    f"response_types_supported includes {t!r}. The "
                    "access token lands in the URL fragment, leaks via "
                    "browser history / referer headers / Sentry-style "
                    "client error trackers, and is replayable until "
                    "expiry."
                ),
                remediation_hint=(
                    "Drop 'token' from response_types_supported. Public "
                    "clients should use authorization_code + PKCE."
                ),
            )
    return None


def _check_request_uri_unrestricted(doc: dict[str, Any]) -> _OauthIssue | None:
    if not doc.get("request_uri_parameter_supported"):
        return None
    if doc.get("require_request_uri_registration") is True:
        return None
    return _OauthIssue(
        name="request_uri_unrestricted",
        cwe="CWE-918",
        severity=6.5,
        cvss_vector=_CVSS_REQUEST_URI,
        title="OIDC IdP accepts request_uri without registration (SSRF)",
        evidence_text=(
            "request_uri_parameter_supported=true AND "
            "require_request_uri_registration is not true. An attacker "
            "can pass request_uri=http://internal/* to make the IdP "
            "fetch arbitrary URLs server-side — SSRF on the IdP host."
        ),
        remediation_hint=(
            "Set require_request_uri_registration=true and maintain a "
            "per-client allow-list, OR disable request_uri entirely."
        ),
    )


_CHECKS: Final = (
    _check_alg_none,
    _check_rs_hs_confusion,
    _check_pkce_not_enforced,
    _check_implicit_grant,
    _check_request_uri_unrestricted,
)


# --- HTTP helpers (mirroring ssrf_probe_cascade for consistency) --------


def _resp_body(stdout: str) -> str:
    if "\r\n\r\n" in stdout:
        return stdout.split("\r\n\r\n", 1)[1]
    if "\n\n" in stdout:
        return stdout.split("\n\n", 1)[1]
    return stdout


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


# --- Step entry point ----------------------------------------------------


@register_step(
    name="oauth_audit_cascade",
    description=(
        "Passive audit of an OIDC/OAuth2 discovery document "
        "(.well-known/openid-configuration). Detects alg=none, RS/HS "
        "algorithm confusion, missing PKCE, implicit grant, and "
        "unrestricted request_uri. Writes one Finding per detected "
        "weakness — multi-issue findings, not first-positive-halts."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "discovery_url": {
                "type": "string",
                "description": (
                    "Full URL to the discovery document, e.g. "
                    "https://idp.example/.well-known/openid-configuration"
                ),
            },
        },
        "required": ["discovery_url"],
    },
    default_timeout_s=30,
)
def step_oauth_audit_cascade(ctx: StepContext) -> StepResult:
    discovery_url = str(ctx.args.get("discovery_url", ""))
    if not discovery_url:
        return StepResult(passed=False, message="discovery_url required")

    resp = ctx.http("GET", discovery_url, headers={"Accept": "application/json"})
    body = _resp_body(resp.stdout or "")
    try:
        doc = json.loads(body)
    except (json.JSONDecodeError, ValueError) as exc:
        return StepResult(
            passed=False,
            message=f"discovery doc not valid JSON: {exc}",
        )
    if not isinstance(doc, dict):
        return StepResult(
            passed=False,
            message="discovery doc not a JSON object",
        )

    issues: list[_OauthIssue] = []
    for check in _CHECKS:
        try:
            issue = check(doc)
        except Exception:
            # A buggy check must not mask others — isolated per-rule.
            continue
        if issue is not None:
            issues.append(issue)

    if not issues:
        return StepResult(
            passed=False,
            message="no OAuth/OIDC misconfigurations detected — doc looks safe",
        )

    host = _extract_host(discovery_url)
    port = _extract_port(discovery_url)
    # Real HTTP status parsed from the curl -i discovery response. The
    # proof for every OIDC weakness IS this fetched document, so the
    # HttpRequestEvidence must carry the genuine code, not a hardcoded 200.
    http_status = http_status_from(resp.stdout)
    written: list[str] = []
    first_evidence: list[Evidence] = []
    for issue in issues:
        finding_id = ctx.vault.next_finding_id()
        evidence: list[Evidence] = [
            ObservationEvidence(text=issue.evidence_text),
            HttpRequestEvidence(
                method="GET",
                url=discovery_url,
                status=http_status,
                excerpt=body[:400],
            ),
        ]
        finding = Finding(
            id=finding_id,
            title=issue.title,
            host=host,
            port=port,
            cvss=issue.severity,
            cwe=issue.cwe,
            cvss_vector=issue.cvss_vector,
            status="confirmed",
            evidence=evidence,
        )
        try:
            finding = validate_finding(finding)
        except EvidenceError:
            # No genuine HTTP status (discovery doc came from cache / a
            # malformed response with no status line): we cannot stand
            # behind a "confirmed" verdict for this issue, so skip it
            # rather than ship a finding that fails validation.
            continue
        if not first_evidence:
            first_evidence = evidence
        slug = re.sub(r"[^a-z0-9]+", "-", issue.name).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding_id}-oidc-{slug}.md",
            model=finding,
            body=(
                f"# {issue.title}\n\n"
                f"Audited discovery URL: <{discovery_url}>\n\n"
                f"## Evidence\n\n{issue.evidence_text}\n\n"
                f"## Remediation\n\n{issue.remediation_hint}\n"
            ),
        )
        written.append(finding_id)

    if not written:
        return StepResult(
            passed=False,
            message=(
                "detected OAuth/OIDC issue(s) but the discovery response "
                "carried no real HTTP status — cannot confirm without "
                "reproducible evidence"
            ),
        )

    return StepResult(
        passed=True,
        evidence=first_evidence,
        finding_id=written[0],
        message=(
            f"{len(written)} OAuth/OIDC misconfiguration(s) at {host}: "
            f"{', '.join(i.name for i in issues)}"
        ),
        next_hint=(
            "for alg=none and RS/HS findings, capture a real id_token "
            "(via login flow) and re-test with jwt_audit_cascade to "
            "confirm verifier behavior end-to-end"
        ),
    )
