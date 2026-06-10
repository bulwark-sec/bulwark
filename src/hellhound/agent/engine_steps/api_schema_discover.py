"""api_schema_discover — find and parse exposed API schemas (R3).

A published API schema is a reconnaissance jackpot: it enumerates the whole
API surface (every path + method) in one document. This step probes the
common schema locations — OpenAPI/Swagger, GraphQL, and OIDC/OAuth
discovery — parses what it finds into an endpoint inventory, records the
exposure as a Finding (so it lands on the graph), and hands the agent the
right next move (rest_verb_tampering / param_mining for REST,
graphql_introspection_probe for GraphQL, oauth_audit_cascade for OIDC).
"""
import json
from typing import Any
from urllib.parse import urlparse

import yaml

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import (
    EvidenceError,
    http_status_from,
    validate_finding,
)
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.engine_steps.recon_sweep import parse_http_response, slug, strip_scheme
from hellhound.guards import ScopeViolation
from hellhound.vault.schema import Finding, HttpRequestEvidence

OPENAPI_PATHS = [
    "/swagger.json", "/openapi.json", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/swagger/v1/swagger.json", "/api/swagger.json",
    "/openapi.yaml", "/api/openapi.json", "/docs/openapi.json",
]
OIDC_PATHS = ["/.well-known/openid-configuration", "/.well-known/oauth-authorization-server"]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query"]

_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_SENSITIVE = ("admin", "user", "account", "internal", "token", "auth", "password", "key", "debug", "config")


# ---------- pure helpers ----------

def _load_structured(text: str) -> Any:
    """Parse JSON, falling back to YAML; None on failure."""
    try:
        return json.loads(text)
    except (json.JSONDecodeError, ValueError):
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError:
            return None


def parse_openapi(text: str) -> dict[str, Any] | None:
    """Parse an OpenAPI/Swagger document → {title, version, paths:[{path,methods}]}.

    Returns None if the body isn't a recognisable schema.
    """
    data = _load_structured(text)
    if not isinstance(data, dict):
        return None
    if "openapi" not in data and "swagger" not in data and "paths" not in data:
        return None
    paths: list[dict[str, Any]] = []
    raw_paths = data.get("paths")
    if isinstance(raw_paths, dict):
        for p, item in raw_paths.items():
            methods = (
                sorted(m.upper() for m in item if isinstance(m, str) and m.lower() in _HTTP_METHODS)
                if isinstance(item, dict) else []
            )
            paths.append({"path": str(p), "methods": methods})
    info = data.get("info") if isinstance(data.get("info"), dict) else {}
    return {
        "title": (info or {}).get("title"),
        "version": data.get("openapi") or data.get("swagger"),
        "paths": paths,
    }


def is_oidc_config(text: str) -> bool:
    """True for an OIDC/OAuth discovery document."""
    data = _load_structured(text)
    return isinstance(data, dict) and "authorization_endpoint" in data and (
        "issuer" in data or "token_endpoint" in data
    )


def sensitive_paths(paths: list[dict[str, Any]]) -> list[str]:
    """Endpoint paths worth attacking first (auth / admin / user / internal …)."""
    out: list[str] = []
    for entry in paths:
        p = str(entry.get("path", ""))
        if any(tok in p.lower() for tok in _SENSITIVE):
            out.append(p)
    return out


# ---------- the cascade ----------

def _ensure_url(target: str) -> str:
    return target if target.startswith(("http://", "https://")) else f"http://{target}"


def _host_port(base_url: str) -> tuple[str, int]:
    u = urlparse(base_url)
    host = (u.hostname or strip_scheme(base_url)).lower()
    port = u.port or (443 if u.scheme == "https" else 80)
    return host, port


def _get(ctx: StepContext, url: str) -> tuple[int | None, str, str]:
    try:
        r = ctx.http("GET", url, timeout=10)
    except (ScopeViolation, Exception):
        return None, "", ""
    status, _headers, _cookies, body = parse_http_response(r.stdout)
    return status, body, r.stdout


@register_step(
    name="api_schema_discover",
    description=(
        "Hunt for an exposed API schema and turn it into an endpoint map. "
        "Probes the common locations — OpenAPI/Swagger (/swagger.json, "
        "/openapi.json, /v3/api-docs, …), GraphQL (/graphql, …) and "
        "OIDC/OAuth discovery (/.well-known/openid-configuration) — parses "
        "what it finds into a path+method inventory, records the exposure as "
        "a Finding (appears on the graph), and points you at the right follow-"
        "up (rest_verb_tampering / param_mining for REST, "
        "graphql_introspection_probe for GraphQL, oauth_audit_cascade for "
        "OIDC). Args: target (URL or host)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "URL or host of the API."},
        },
        "required": ["target"],
    },
    default_timeout_s=180,
)
def step_api_schema_discover(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="api_schema_discover requires a 'target'")
    base_url = _ensure_url(target).rstrip("/")
    host, port = _host_port(base_url)

    # --- OpenAPI / Swagger ---
    openapi_hit: dict[str, Any] | None = None
    openapi_url = ""
    openapi_stdout = ""
    for path in OPENAPI_PATHS:
        status, body, stdout = _get(ctx, base_url + path)
        if status == 200 and body:
            parsed = parse_openapi(body)
            if parsed and parsed["paths"]:
                openapi_hit = parsed
                openapi_url = base_url + path
                openapi_stdout = stdout
                break

    # --- OIDC / OAuth ---
    oidc_url = ""
    for path in OIDC_PATHS:
        status, body, _stdout = _get(ctx, base_url + path)
        if status == 200 and is_oidc_config(body):
            oidc_url = base_url + path
            break

    # --- GraphQL (presence only — deep introspection is its own step) ---
    graphql_url = ""
    for path in GRAPHQL_PATHS:
        url = base_url + path
        try:
            r = ctx.http(
                "POST", url, data='{"query":"{__typename}"}',
                headers={"Content-Type": "application/json"}, timeout=10,
            )
        except (ScopeViolation, Exception):
            continue
        status, _h, _c, body = parse_http_response(r.stdout)
        if status in (200, 400) and ("__typename" in body or '"data"' in body or "errors" in body):
            graphql_url = url
            break

    if not (openapi_hit or oidc_url or graphql_url):
        return StepResult(
            passed=False,
            message=f"no API schema exposed at {host}",
            next_hint="try crawl() for endpoints, or dir_brute the /api path",
        )

    finding_id: str | None = None
    hints: list[str] = []

    if openapi_hit:
        paths = openapi_hit["paths"]
        hot = sensitive_paths(paths)
        # endpoint inventory note
        notes_dir = ctx.vault.root / "notes"
        notes_dir.mkdir(parents=True, exist_ok=True)
        inventory = "\n".join(
            f"- `{' '.join(e['methods']) or 'GET'}` {e['path']}" for e in paths
        )
        (notes_dir / f"api-schema-{slug(host)}.md").write_text(
            f"# API schema — {host}\n\n"
            f"Source: {openapi_url}\nTitle: {openapi_hit.get('title')}  "
            f"Version: {openapi_hit.get('version')}\n\n"
            f"{len(paths)} endpoint(s), {len(hot)} sensitive.\n\n"
            f"## Sensitive\n" + ("\n".join(f"- {p}" for p in hot[:50]) or "_none_")
            + f"\n\n## All endpoints\n{inventory}\n"
        )
        fid = ctx.vault.next_finding_id()
        finding_id = fid
        real_status = http_status_from(openapi_stdout)
        finding = Finding(
            id=fid,
            title=f"Exposed API schema ({len(paths)} endpoints)",
            host=host, port=port, cvss=5.3, cwe="CWE-200",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            status="confirmed",
            evidence=[HttpRequestEvidence(
                method="GET", url=openapi_url, status=real_status,
                excerpt=f"{len(paths)} paths; sample: {', '.join(p['path'] for p in paths[:5])}",
            )],
        )
        try:
            finding = validate_finding(finding)
        except EvidenceError:
            # No real HTTP status line in the captured response → can't stand
            # as a confirmed finding. Downgrade to a candidate (the endpoint
            # inventory note is still recorded) and re-validate.
            finding.status = "candidate"
            finding = validate_finding(finding)
        ctx.vault.write_note(
            path=f"findings/{fid}-exposed-api-schema-{slug(host)}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"`{openapi_url}` serves a full OpenAPI/Swagger document — "
                f"{len(paths)} endpoints, {len(hot)} sensitive. The whole API "
                f"surface is enumerable.\n\n"
                f"Sensitive paths:\n" + ("\n".join(f"- `{p}`" for p in hot[:20]) or "- (none flagged)")
                + "\n\nNext: rest_verb_tampering + param_mining on these; check BOLA/IDOR on id-bearing routes.\n"
            ),
        )
        hints.append(
            f"OpenAPI at {openapi_url}: {len(paths)} endpoints ({len(hot)} sensitive) — "
            f"run rest_verb_tampering / param_mining / idor on them"
        )

    if graphql_url:
        hints.append(f"GraphQL endpoint at {graphql_url} — run graphql_introspection_probe")
    if oidc_url:
        hints.append(f"OIDC config at {oidc_url} — run oauth_audit_cascade")

    msg_bits = []
    if openapi_hit:
        msg_bits.append(f"OpenAPI ({len(openapi_hit['paths'])} endpoints)")
    if graphql_url:
        msg_bits.append("GraphQL")
    if oidc_url:
        msg_bits.append("OIDC")
    message = f"API schema discovered at {host}: " + ", ".join(msg_bits)

    return StepResult(
        passed=True,
        evidence=[HttpRequestEvidence(method="GET", url=openapi_url or graphql_url or oidc_url, status=200, excerpt=message)],
        message=message,
        finding_id=finding_id,
        next_hint=" · ".join(hints),
    )
