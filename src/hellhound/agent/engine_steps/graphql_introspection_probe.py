"""graphql_introspection_probe — POST __schema, flag if introspection enabled.

Sends the standard GraphQL introspection query to a target endpoint. If the
response includes __schema data with types/queries/mutations, the endpoint
exposes its full schema → CWE-200 Information Exposure finding.

Finding: CWE-200 (Information Exposure). CVSS 5.3 — info-disclosure only,
no integrity/availability impact.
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

_INTROSPECTION_QUERY = (
    "query IntrospectionQuery { "
    "__schema { "
    "queryType { name } "
    "mutationType { name } "
    "types { name fields { name } } "
    "} }"
)


# ---------------------------------------------------------------------------
# Internal dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _IntrospectionResult:
    succeeded: bool
    types_count: int
    queries_count: int
    mutations_count: int
    raw_excerpt: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_introspection_response(http_response: str) -> _IntrospectionResult:
    """Look for __schema in the response body; count types/queries/mutations."""
    # Skip status check; just look for __schema in body
    body_split = re.split(r"\r?\n\r?\n", http_response, maxsplit=1)
    body = body_split[1] if len(body_split) == 2 else http_response
    if "__schema" not in body and '"types"' not in body:
        return _IntrospectionResult(False, 0, 0, 0, body[:200])
    try:
        data = _json.loads(body)
    except _json.JSONDecodeError:
        return _IntrospectionResult(False, 0, 0, 0, body[:200])
    schema = data.get("data", {}).get("__schema", {}) if isinstance(data, dict) else {}
    if not schema:
        return _IntrospectionResult(False, 0, 0, 0, body[:200])
    types = schema.get("types") or []
    types_count = len([t for t in types if isinstance(t, dict)])
    query_type = schema.get("queryType") or {}
    queries_count = 1 if query_type.get("name") else 0
    mutation_type = schema.get("mutationType") or {}
    mutations_count = 1 if mutation_type.get("name") else 0
    # Extract type names for the excerpt
    type_names = [t.get("name") for t in types[:10] if isinstance(t, dict) and t.get("name")]
    type_names_str = [str(n) for n in type_names if n]
    raw_excerpt = (
        f"queryType={query_type.get('name')!r} "
        f"mutationType={mutation_type.get('name')!r} "
        f"types[{types_count}]: {', '.join(type_names_str)}"
    )
    return _IntrospectionResult(True, types_count, queries_count, mutations_count, raw_excerpt)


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
    name="graphql_introspection_probe",
    description=(
        "POST a GraphQL __schema introspection query to the target endpoint. "
        "Positive when the server returns the full schema (types/queries/"
        "mutations). Args: target (GraphQL endpoint URL)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=30,
)
def step_graphql_introspection_probe(ctx: StepContext) -> StepResult:
    """POST introspection query; flag if schema is exposed."""
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")
    body = _json.dumps({"query": _INTROSPECTION_QUERY})
    headers = {"Content-Type": "application/json"}
    try:
        resp = ctx.http("POST", target, headers=headers, data=body, timeout=15)
    except Exception as exc:
        return StepResult(passed=False, message=f"introspection probe failed: {exc}")

    parsed = _parse_introspection_response(resp.stdout or "")
    if not parsed.succeeded:
        return StepResult(passed=False, message=f"introspection disabled or empty schema; excerpt: {parsed.raw_excerpt}")

    evidence: list[Evidence] = [
        ObservationEvidence(
            text=f"GraphQL introspection enabled — exposes {parsed.types_count} types, "
                 f"{parsed.queries_count} root query type(s), {parsed.mutations_count} mutation type(s)",
        ),
        HttpRequestEvidence(
            method="POST", url=target, status=http_status_from(resp.stdout),
            excerpt=parsed.raw_excerpt[:300],
        ),
    ]
    try:
        finding = validate_finding(Finding(
            id=ctx.vault.next_finding_id(),
            title=f"GraphQL introspection enabled on {target}",
            host=_extract_host(target),
            port=_extract_port(target),
            cvss=5.3, cwe="CWE-200",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            status="confirmed",
            evidence=evidence,
        ))
    except EvidenceError:
        # No real HTTP status in the response → cannot confirm. Downgrade to a
        # candidate; the ObservationEvidence still carries the disclosure signal.
        finding = validate_finding(Finding(
            id=ctx.vault.next_finding_id(),
            title=f"GraphQL introspection enabled on {target}",
            host=_extract_host(target),
            port=_extract_port(target),
            cvss=5.3, cwe="CWE-200",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            status="candidate",
            evidence=evidence,
        ))
    ctx.vault.write_note(
        path=f"findings/{finding.id}-graphql-introspection.md",
        model=finding,
        body=f"# {finding.title}\n\n{parsed.raw_excerpt}\n\n"
             f"Schema exposes {parsed.types_count} types. Worth grep'ing for "
             f"sensitive type/field names (admin, secret, internal_, debug_).\n",
    )
    return StepResult(
        passed=True, evidence=evidence,
        message=f"introspection enabled — {parsed.types_count} types disclosed",
        finding_id=finding.id,
        next_hint="grep schema for sensitive type names; test mutations on admin-flavored types",
    )
