"""graphql_batching_probe — POST a 100-element batched query, flag if processed.

Sends a JSON ARRAY of N identical GraphQL queries in one request body. Real
GraphQL servers either reject batches OR rate-limit early. A vulnerable server
processes ALL N queries and returns N responses → no rate-limit on batched
requests = trivial DoS or bypass for rate-limited operations like login.

Finding: CWE-770 (Allocation of Resources Without Limits) + CWE-307 (Improper
Restriction of Authentication Attempts — relevant for login mutations). CVSS
5-7.
"""
import json as _json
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
# Module-level constants
# ---------------------------------------------------------------------------

_DEFAULT_BATCH_SIZE = 100
_DEFAULT_QUERY = "{__typename}"


# ---------------------------------------------------------------------------
# Internal dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _BatchResult:
    succeeded: bool
    sent_count: int
    received_count: int
    raw_excerpt: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_batch_response(http_response: str, expected_count: int) -> _BatchResult:
    """Parse batch response; count received items and check for 90%+ success."""
    # Skip status line if present
    body_split = re.split(r"\r?\n\r?\n", http_response, maxsplit=1)
    body = body_split[1] if len(body_split) == 2 else http_response

    try:
        data = _json.loads(body)
    except _json.JSONDecodeError:
        return _BatchResult(False, expected_count, 0, body[:200])

    # Batch response must be a list
    if not isinstance(data, list):
        # Not a batched response — server rejected the batch shape.
        return _BatchResult(False, expected_count, 0, body[:200])

    received = len(data)
    # Positive if 90%+ of queries got responses AND we got > 1 response.
    succeeded = received >= int(expected_count * 0.9) and received > 1
    excerpt = (
        f"sent={expected_count} received={received} "
        f"(sample: {_json.dumps(data[0]) if data else 'empty'})"
    )
    return _BatchResult(succeeded, expected_count, received, excerpt[:300])


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


# ---------------------------------------------------------------------------
# Engine step
# ---------------------------------------------------------------------------


@register_step(
    name="graphql_batching_probe",
    description=(
        "POST a 100-element batched GraphQL query (configurable). Positive "
        "when server returns 90%+ of expected responses → unrestricted "
        "batching, trivial DoS or rate-limit bypass for sensitive ops "
        "(login, token-mint). Args: target, optional batch_size (default 100), "
        "optional query (default '{__typename}')."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "batch_size": {"type": "integer"},
            "query": {"type": "string"},
        },
        "required": ["target"],
    },
    default_timeout_s=30,
)
def step_graphql_batching_probe(ctx: StepContext) -> StepResult:
    """POST a batched GraphQL query; flag if server processes all items."""
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    batch_size = int(ctx.args.get("batch_size", _DEFAULT_BATCH_SIZE))
    if batch_size <= 1:
        return StepResult(passed=False, message="batch_size must be > 1")

    query = str(ctx.args.get("query", _DEFAULT_QUERY))

    # Build the batch as a JSON array of query objects
    batch = [{"query": query} for _ in range(batch_size)]
    body = _json.dumps(batch)
    headers = {"Content-Type": "application/json"}

    try:
        resp = ctx.http("POST", target, headers=headers, data=body, timeout=20)
    except Exception as exc:
        return StepResult(passed=False, message=f"batching probe failed: {exc}")

    parsed = _parse_batch_response(resp.stdout or "", batch_size)
    if not parsed.succeeded:
        return StepResult(
            passed=False,
            message=(
                f"batching restricted or unsupported "
                f"(sent={parsed.sent_count}, received={parsed.received_count})"
            ),
        )

    evidence: list[Evidence] = [
        ObservationEvidence(
            text=(
                f"server processed {parsed.received_count}/{parsed.sent_count} "
                f"batched queries; no rate-limiting / allocation guard observed"
            ),
        ),
        HttpRequestEvidence(
            method="POST",
            url=target,
            status=http_status_from(resp.stdout),
            excerpt=parsed.raw_excerpt,
        ),
    ]

    try:
        finding = validate_finding(
            Finding(
                id=ctx.vault.next_finding_id(),
                title=f"GraphQL batching unrestricted on {target}",
                host=_extract_host(target),
                port=_extract_port(target),
                cvss=6.5,
                cwe="CWE-770",
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
                status="confirmed",
                evidence=evidence,
            )
        )
    except EvidenceError as exc:
        # The batch was processed, but the response carried no real HTTP status
        # line (e.g. not fetched with -i) — we cannot prove the request ran, so
        # we refuse to rubber-stamp a 'confirmed' finding.
        return StepResult(
            passed=False,
            message=(
                f"batching appears unrestricted "
                f"(sent={parsed.sent_count}, received={parsed.received_count}) "
                f"but no reproducible HTTP evidence captured: {exc}"
            ),
        )

    ctx.vault.write_note(
        path=f"findings/{finding.id}-graphql-batching.md",
        model=finding,
        body=(
            f"# {finding.title}\n\n"
            f"Server processed all {parsed.received_count} batched queries "
            f"in a single POST. This bypasses any per-request rate limit; "
            f"combine with auth mutations for credential-stuffing or token-mint "
            f"attacks (CWE-307).\n"
        ),
    )

    return StepResult(
        passed=True,
        evidence=evidence,
        message=(
            f"batching unrestricted — "
            f"server processed {parsed.received_count}/{parsed.sent_count}"
        ),
        finding_id=finding.id,
        next_hint=(
            "repeat with a login mutation "
            "(batch_size=50, query='mutation { login(...) }') "
            "to demo rate-limit bypass"
        ),
    )
