"""idor_cascade — detect IDOR via 3-strategy cascade.

Strategies (in order):
  1. sequential_id  — extract /N/ from URL path, probe N±1/±5/±10, compare sizes
  2. uuid_swap      — swap UUID in URL for a random one (usually negative; kept for evidence)
  3. user_id_param  — swap user_id/uid/user query param to alt_user_id, compare responses

Cascade returns on first positive. Finding: CWE-639. CVSS 7.5 (conservative
upper bound: IDOR leaking auth-scoped data).
"""
import re
import uuid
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
# Compiled regexes (module-level per AGENTS.md hard rule)
# ---------------------------------------------------------------------------

_NUMERIC_ID_RE = re.compile(r"/(\d+)(?:/|$|\?)")
_UUID_RE = re.compile(
    r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b",
    re.IGNORECASE,
)
_USER_ID_PARAM_RE = re.compile(
    r"(?:^|[?&])(user_id|uid|user)=(\d+)",
    re.IGNORECASE,
)

# Deltas to probe for sequential ID strategy
_SEQ_DELTAS = (1, -1, 5, -5, 10, -10)

# Identity / business fields whose presence in a neighbour object turns a
# bare size delta into a high-confidence IDOR. A 200 response that merely
# differs in size (timestamps, nonces, request ids) is NOT enough.
_BUSINESS_FIELD_RE = re.compile(
    r'"(?:e?mail|user(?:name|_?id)?|first_?name|last_?name|full_?name|phone|'
    r'address|ssn|dob|date_of_birth|token|api_?key|secret|password|'
    r'account(?:_?id)?|balance|card|iban)"\s*:',
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _CascadeAttempt:
    method: str
    evidence_text: str
    payload_url: str
    succeeded: bool
    # Raw curl -i body of the confirming response. Carried so the finding can
    # derive a REAL HTTP status via http_status_from() instead of a hardcoded
    # placeholder — required to pass the confirmed-evidence bar.
    response_stdout: str = ""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _build_auth_headers(auth_session: str | None) -> dict[str, str]:
    """Heuristically convert auth_session to a request header dict.

    - Starts with 'Bearer ' or looks like a JWT (two dots) → Authorization header.
    - Otherwise treat as a Cookie string.
    - Empty / None → empty dict (unauthenticated probe).
    """
    if not auth_session:
        return {}
    stripped = auth_session.strip()
    if stripped.startswith("Bearer ") or stripped.count(".") == 2:
        bearer = stripped if stripped.startswith("Bearer ") else f"Bearer {stripped}"
        return {"Authorization": bearer}
    return {"Cookie": stripped}


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


def _build_finding(
    ctx: StepContext,
    *,
    target: str,
    attempt: _CascadeAttempt,
) -> Finding:
    cvss_vector = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    evidence: list[Evidence] = [
        ObservationEvidence(text=f"{attempt.method}: {attempt.evidence_text}"),
        HttpRequestEvidence(
            method="GET",
            url=attempt.payload_url,
            status=http_status_from(attempt.response_stdout),
            excerpt=attempt.evidence_text[:200],
        ),
    ]
    return validate_finding(
        Finding(
            id=ctx.vault.next_finding_id(),
            title=f"IDOR on {_extract_host(target)}",
            host=_extract_host(target),
            port=_extract_port(target),
            cvss=7.5,
            cwe="CWE-639",
            cvss_vector=cvss_vector,
            status="confirmed",
            evidence=evidence,
        )
    )


# ---------------------------------------------------------------------------
# Strategy 1 — sequential numeric ID probing
# ---------------------------------------------------------------------------

def _strategy_sequential_id(
    ctx: StepContext,
    *,
    target: str,
    auth_headers: dict[str, str],
) -> _CascadeAttempt | None:
    """Extract /N/ from URL path, probe N±1/±5/±10, compare sizes vs baseline.

    Positive if a neighbor ID returns 200 with body size delta >50B AND the
    body differs from the baseline — indicates a different object was returned.
    """
    m = _NUMERIC_ID_RE.search(target)
    if not m:
        return None

    original_id = int(m.group(1))
    baseline_resp = ctx.http("GET", target, headers=auth_headers, timeout=8)
    baseline_body = baseline_resp.stdout or ""
    baseline_size = len(baseline_body)

    for delta in _SEQ_DELTAS:
        new_id = original_id + delta
        if new_id < 0:
            continue
        neighbor_url = target[: m.start(1)] + str(new_id) + target[m.end(1) :]
        neighbor_resp = ctx.http("GET", neighbor_url, headers=auth_headers, timeout=8)
        neighbor_body = neighbor_resp.stdout or ""

        if "HTTP/1.1 200" in neighbor_body or "HTTP/2 200" in neighbor_body:
            size_delta = abs(len(neighbor_body) - baseline_size)
            field = _BUSINESS_FIELD_RE.search(neighbor_body)
            # High-confidence IDOR needs a 200 that (a) differs from baseline
            # by a non-trivial margin AND (b) exposes an identity/business
            # field. The old 50B-delta-only rule fired on timestamps/nonces in
            # dynamic responses; require >200B + a real field to cut the noise.
            if size_delta > 200 and neighbor_body != baseline_body and field:
                return _CascadeAttempt(
                    method="sequential_id",
                    evidence_text=(
                        f"id={original_id}→{new_id}: baseline {baseline_size}B, "
                        f"neighbor {len(neighbor_body)}B (delta {size_delta}B); "
                        f"exposes field {field.group(0)}"
                    ),
                    payload_url=neighbor_url,
                    succeeded=True,
                    response_stdout=neighbor_body,
                )
    return None


# ---------------------------------------------------------------------------
# Strategy 2 — UUID swap
# ---------------------------------------------------------------------------

def _strategy_uuid_swap(
    ctx: StepContext,
    *,
    target: str,
    auth_headers: dict[str, str],
) -> _CascadeAttempt | None:
    """Swap a UUID in the URL for a random one.

    This almost always returns 403/404 in a correctly-implemented app.
    Kept in the cascade as evidence artefact; positive result is rare but
    meaningful — the server returned 200 with a random UUID.
    """
    m = _UUID_RE.search(target)
    if not m:
        return None

    original_uuid = m.group(1)
    swapped_url = target.replace(original_uuid, str(uuid.uuid4()), 1)
    resp = ctx.http("GET", swapped_url, headers=auth_headers, timeout=8)
    body = resp.stdout or ""

    if "HTTP/1.1 200" in body or "HTTP/2 200" in body:
        return _CascadeAttempt(
            method="uuid_swap",
            evidence_text=f"swapped UUID returned 200; original {original_uuid} → random",
            payload_url=swapped_url,
            succeeded=True,
            response_stdout=body,
        )
    return None


# ---------------------------------------------------------------------------
# Strategy 3 — user_id query-param swap
# ---------------------------------------------------------------------------

def _strategy_user_id_param(
    ctx: StepContext,
    *,
    target: str,
    auth_headers: dict[str, str],
    alt_user_id: str | None,
) -> _CascadeAttempt | None:
    """Swap user_id/uid/user query param to alt_user_id; compare responses.

    Positive if the swapped request returns 200 and a different body from
    the baseline — indicates the server returned a different user's data.
    """
    if not alt_user_id:
        return None

    m = _USER_ID_PARAM_RE.search(target)
    if not m:
        return None

    swapped_url = target[: m.start(2)] + str(alt_user_id) + target[m.end(2) :]
    baseline_resp = ctx.http("GET", target, headers=auth_headers, timeout=8)
    swapped_resp = ctx.http("GET", swapped_url, headers=auth_headers, timeout=8)

    swapped_body = swapped_resp.stdout or ""
    baseline_body = baseline_resp.stdout or ""

    if ("HTTP/1.1 200" in swapped_body or "HTTP/2 200" in swapped_body) and swapped_body != baseline_body:
        return _CascadeAttempt(
            method="user_id_param",
            evidence_text=(
                f"user_id swap: orig {len(baseline_body)}B vs swapped {len(swapped_body)}B"
            ),
            payload_url=swapped_url,
            succeeded=True,
            response_stdout=swapped_body,
        )
    return None


# ---------------------------------------------------------------------------
# Top-level orchestrator
# ---------------------------------------------------------------------------

def _emit_finding(ctx: StepContext, *, target: str, attempt: _CascadeAttempt) -> StepResult | None:
    """Build a validated Finding, write the vault note, return a StepResult.

    Returns ``None`` when the confirming response carried no real HTTP status
    line (``http_status_from`` → ``None``) so ``validate_finding`` rejects it:
    the attempt cannot prove itself, so the cascade treats it as not-confirmed
    and falls through to the next strategy rather than writing a hollow finding.
    """
    try:
        finding = _build_finding(ctx, target=target, attempt=attempt)
    except EvidenceError:
        return None
    slug = re.sub(r"[^a-z0-9]+", "-", attempt.method.lower()).strip("-")
    ctx.vault.write_note(
        path=f"findings/{finding.id}-idor-{slug}.md",
        model=finding,
        body=(
            f"# {finding.title}\n\n"
            f"Confirmed via `{attempt.method}` strategy.\n\n"
            f"## Payload URL\n```\n{attempt.payload_url}\n```\n\n"
            f"## Evidence\n```\n{attempt.evidence_text[:500]}\n```\n"
        ),
    )
    return StepResult(
        passed=True,
        evidence=list(finding.evidence),
        message=f"confirmed via {attempt.method}",
        finding_id=finding.id,
        next_hint="enumerate accessible object IDs; attempt write operations for privilege escalation",
    )


@register_step(
    name="idor_cascade",
    description=(
        "Detect IDOR (CWE-639) via 3-strategy cascade: sequential numeric ID "
        "probing, UUID swap, and user_id query-param swap. Returns on first "
        "positive. Args: target (URL with path ID or user_id param), "
        "auth_session (optional cookie/bearer token), "
        "alt_user_id (optional second account ID for param swap)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "auth_session": {"type": "string"},
            "alt_user_id": {"type": "string"},
        },
        "required": ["target"],
    },
    default_timeout_s=120,
)
def step_idor_cascade(ctx: StepContext) -> StepResult:
    """Cascade through 3 IDOR detection strategies; return on first positive."""
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    auth_session: str | None = ctx.args.get("auth_session")
    alt_user_id: str | None = ctx.args.get("alt_user_id")
    auth_headers = _build_auth_headers(auth_session)

    tried: list[str] = []

    # Strategy 1 — sequential numeric ID
    try:
        attempt1 = _strategy_sequential_id(ctx, target=target, auth_headers=auth_headers)
    except Exception as exc:
        attempt1 = None
        tried.append(f"sequential_id(crashed: {exc})")
    if attempt1 is not None and attempt1.succeeded:
        result1 = _emit_finding(ctx, target=target, attempt=attempt1)
        if result1 is not None:
            return result1
        tried.append("sequential_id(unverifiable: no real HTTP status)")
    elif attempt1 is not None:
        tried.append(attempt1.method)

    # Strategy 2 — UUID swap
    try:
        attempt2 = _strategy_uuid_swap(ctx, target=target, auth_headers=auth_headers)
    except Exception as exc:
        attempt2 = None
        tried.append(f"uuid_swap(crashed: {exc})")
    if attempt2 is not None and attempt2.succeeded:
        result2 = _emit_finding(ctx, target=target, attempt=attempt2)
        if result2 is not None:
            return result2
        tried.append("uuid_swap(unverifiable: no real HTTP status)")
    elif attempt2 is not None:
        tried.append(attempt2.method)

    # Strategy 3 — user_id query-param swap
    try:
        attempt3 = _strategy_user_id_param(
            ctx, target=target, auth_headers=auth_headers, alt_user_id=alt_user_id,
        )
    except Exception as exc:
        attempt3 = None
        tried.append(f"user_id_param(crashed: {exc})")
    if attempt3 is not None and attempt3.succeeded:
        result3 = _emit_finding(ctx, target=target, attempt=attempt3)
        if result3 is not None:
            return result3
        tried.append("user_id_param(unverifiable: no real HTTP status)")
    elif attempt3 is not None:
        tried.append(attempt3.method)

    return StepResult(
        passed=False,
        message=f"all 3 IDOR strategies failed; tried {tried}",
    )
