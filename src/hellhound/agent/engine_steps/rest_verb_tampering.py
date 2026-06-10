"""rest_verb_tampering — try multiple HTTP verbs, flag inconsistent auth.

For a target endpoint, probe GET/POST/PUT/PATCH/DELETE/HEAD. Get baseline GET
response status. Flag inconsistent auth as a finding: e.g., GET 401/403/405
but PUT/DELETE returns 200/201/204 → confirmed missing-auth on state-changing
verbs (CWE-862 Missing Authorization).

Finding: CWE-862. CVSS depends on which verb:
- DELETE/PUT accepting unauth → 8.6 (high impact, attacker can mutate/destroy)
- POST/PATCH accepting unauth → 7.5
- HEAD accepting differently → 5.3 (info disclosure only)
"""
import re
from dataclasses import dataclass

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

# ---------------------------------------------------------------------------
# Module-level constants (AGENTS.md: no function-level imports)
# ---------------------------------------------------------------------------

_DEFAULT_VERBS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD")
# Status codes implying "auth required / not allowed"
_BLOCKED_STATUSES = (401, 403, 405)
# Status codes implying success
_SUCCESS_STATUSES = (200, 201, 204)
# State-changing verbs that should NOT silently succeed without auth
_HIGH_IMPACT_VERBS = frozenset({"PUT", "DELETE"})
_MEDIUM_IMPACT_VERBS = frozenset({"POST", "PATCH"})


# ---------------------------------------------------------------------------
# Internal dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _VerbProbe:
    verb: str
    status: int
    body_excerpt: str
    raw: str  # full curl -i stdout, kept for real-status evidence


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _build_auth_headers(auth_session: str | None) -> dict[str, str]:
    """Heuristically convert auth_session to a request header dict.

    - Starts with 'Bearer ' → Authorization header as-is.
    - Contains '=' → treat as Cookie string.
    - Otherwise → wrap in Authorization: Bearer.
    - Empty / None → empty dict (unauthenticated probe).
    """
    if not auth_session:
        return {}
    if auth_session.lower().startswith("bearer "):
        return {"Authorization": auth_session}
    if "=" in auth_session:
        return {"Cookie": auth_session}
    return {"Authorization": f"Bearer {auth_session}"}


def _extract_status(http_response: str) -> int:
    """Pull the numeric status from `HTTP/X.Y NNN ...`."""
    m = re.search(r"HTTP/[\d.]+\s+(\d+)", http_response)
    return int(m.group(1)) if m else 0


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


def _probe_verb(
    ctx: StepContext,
    *,
    target: str,
    verb: str,
    auth_headers: dict[str, str],
) -> _VerbProbe:
    """Send HTTP request with given verb; extract status code."""
    resp = ctx.http(verb, target, headers=auth_headers, timeout=8)
    body = resp.stdout or ""
    return _VerbProbe(
        verb=verb,
        status=_extract_status(body),
        body_excerpt=body[:200],
        raw=body,
    )


def _severity_for(verb: str) -> tuple[float, str]:
    """Return (CVSS score, CVSS vector) based on verb type."""
    if verb in _HIGH_IMPACT_VERBS:
        return 8.6, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    if verb in _MEDIUM_IMPACT_VERBS:
        return 7.5, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    return 5.3, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"


# ---------------------------------------------------------------------------
# Engine step
# ---------------------------------------------------------------------------


@register_step(
    name="rest_verb_tampering",
    description=(
        "Probe a REST endpoint with GET/POST/PUT/PATCH/DELETE/HEAD. Flag "
        "inconsistent auth (GET 401 but PUT 200 = unauth state-mutation). "
        "Args: target, optional auth_session, optional verbs_to_try."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "auth_session": {"type": "string"},
            "verbs_to_try": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["target"],
    },
    default_timeout_s=90,
)
def step_rest_verb_tampering(ctx: StepContext) -> StepResult:
    """Probe endpoint with multiple verbs; flag inconsistent auth."""
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    auth_headers = _build_auth_headers(ctx.args.get("auth_session"))
    verbs = ctx.args.get("verbs_to_try") or list(_DEFAULT_VERBS)
    if "GET" not in verbs:
        verbs = ["GET", *verbs]  # always probe GET as baseline reference

    probes: list[_VerbProbe] = []
    for verb in verbs:
        try:
            probe = _probe_verb(ctx, target=target, verb=verb, auth_headers=auth_headers)
        except Exception as exc:
            ctx.audit.append(
                {
                    "event": "engine_step.verb_tampering.error",
                    "verb": verb,
                    "error": str(exc),
                }
            )
            continue
        probes.append(probe)

    # Find the GET baseline.
    get_probe = next((p for p in probes if p.verb == "GET"), None)
    if get_probe is None:
        return StepResult(
            passed=False,
            message="GET probe failed; cannot establish baseline",
        )

    findings_written: list[str] = []
    evidence_obs: list[Evidence] = []

    for probe in probes:
        if probe.verb == "GET":
            continue
        # Inconsistency: GET blocked but this verb succeeded.
        if get_probe.status in _BLOCKED_STATUSES and probe.status in _SUCCESS_STATUSES:
            cvss, vector = _severity_for(probe.verb)
            # Use the REAL status parsed from the verb's curl -i response, not a
            # hardcoded/derived value, so the evidence is reproducible.
            evidence: Evidence = HttpRequestEvidence(
                method=probe.verb,
                url=target,
                status=http_status_from(probe.raw),
                excerpt=probe.body_excerpt[:200],
            )
            finding = Finding(
                id=ctx.vault.next_finding_id(),
                title=f"Auth bypass via {probe.verb} on {target}",
                host=_extract_host(target),
                port=_extract_port(target),
                cvss=cvss,
                cwe="CWE-862",
                cvss_vector=vector,
                status="confirmed",
                evidence=[
                    ObservationEvidence(
                        text=(
                            f"GET returned {get_probe.status}, but {probe.verb} returned "
                            f"{probe.status} on the same endpoint"
                        ),
                    ),
                    evidence,
                ],
            )
            try:
                finding = validate_finding(finding)
            except EvidenceError as exc:
                # No real HTTP status to back the confirmation (e.g. response
                # lacked an 'HTTP/x.y NNN' line) — skip this verb rather than
                # writing an unsupported confirmed finding.
                ctx.audit.append(
                    {
                        "event": "engine_step.verb_tampering.unconfirmed",
                        "verb": probe.verb,
                        "error": str(exc),
                    }
                )
                continue
            evidence_obs.append(evidence)
            ctx.vault.write_note(
                path=f"findings/{finding.id}-verb-tampering-{probe.verb.lower()}.md",
                model=finding,
                body=(
                    f"# {finding.title}\n\n"
                    f"GET {target} → {get_probe.status}\n"
                    f"{probe.verb} {target} → {probe.status}\n\n"
                    f"State-changing verb succeeded where GET was blocked. Likely "
                    f"missing authorization on the {probe.verb} handler.\n"
                ),
            )
            findings_written.append(finding.id)

    if findings_written:
        return StepResult(
            passed=True,
            evidence=evidence_obs,
            message=f"{len(findings_written)} verb(s) bypass auth (GET={get_probe.status})",
            finding_id=findings_written[0],
            next_hint="exploit the unauth verb to mutate state; document scope of access",
        )
    return StepResult(
        passed=False,
        message=f"no verb-tampering signal across {len(probes)} probes (baseline GET={get_probe.status})",
    )
