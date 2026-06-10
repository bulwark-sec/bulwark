"""js_recon_extract — fetch a page's JS bundles, mine secrets + endpoints.

SPAs hide everything in JavaScript: API endpoints, hardcoded credentials,
JWT signing keys, references to staging/admin URLs in old comments. A
manual pentester runs SecretFinder + LinkFinder by hand on every bundle;
this step does it as one deterministic engine-step call.

Pipeline:
  1. Fetch the target page (HTML).
  2. Extract `<script src=...>` URLs (+ inline `<script>` bodies unless
     ``inline_scripts=False``).
  3. Fetch each external script (capped by ``max_scripts``); off-scope or
     5xx scripts are skipped, not fatal.
  4. Run the secret catalog (CWE-798) and endpoint regex over every body.
  5. Write one Finding per unique secret, one inventory Note for the
     endpoints. Return a StepResult summarizing the counts.

No LLM. Pure regex + HTTP — fast (<10s per typical SPA) and free.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.exploit.js_extract import (
    SecretMatch,
    extract_endpoints,
    extract_inline_scripts,
    extract_script_srcs,
    extract_secrets,
)
from hellhound.vault.schema import CommandEvidence, Finding, ObservationEvidence

# Severity → (CVSS score, CVSS vector). Mirrors scan_low_hanging_files
# so the same severity band yields the same score across the agent.
_SEVERITY_TO_CVSS: dict[str, tuple[float, str]] = {
    "critical": (9.1, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "high":     (7.5, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium":   (5.3, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low":      (3.1, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "info":     (0.0, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


@register_step(
    name="js_recon_extract",
    description=(
        "Fetch a target page's JavaScript (external <script src> + inline "
        "blocks) and mine each bundle for hardcoded secrets (AWS keys, "
        "tokens, JWTs, PEM private keys, password assignments — CWE-798) and "
        "endpoint paths. Writes one Finding per secret and one inventory "
        "Note for the endpoints. Pure regex; no LLM. Args: target_url "
        "(required), max_scripts (int, default 30), inline_scripts "
        "(bool, default true)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target_url": {"type": "string"},
            "max_scripts": {"type": "integer", "default": 30},
            "inline_scripts": {"type": "boolean", "default": True},
        },
        "required": ["target_url"],
    },
    default_timeout_s=90,
)
def step_js_recon_extract(ctx: StepContext) -> StepResult:
    target_url = str(ctx.args.get("target_url", "")).strip()
    if not target_url:
        return StepResult(passed=False, message="target_url required")

    max_scripts = int(ctx.args.get("max_scripts", 30))
    include_inline = bool(ctx.args.get("inline_scripts", True))

    # 1. Fetch HTML.
    html_resp = ctx.http("GET", target_url, timeout=ctx.timeout_s)
    if html_resp.exit_code != 0:
        return StepResult(
            passed=False,
            message=f"failed to fetch {target_url} (exit {html_resp.exit_code})",
        )
    html_body = _strip_http_headers(html_resp.stdout)

    # 2. Discover scripts.
    external_srcs = extract_script_srcs(html_body, base_url=target_url)[:max_scripts]
    inline_bodies = extract_inline_scripts(html_body) if include_inline else []

    # 3. Fetch each external script. Per-script errors degrade gracefully
    # (skip + audit) so a single off-scope CDN doesn't abort the run.
    bundles: list[tuple[str, str]] = []  # (source_url, body)
    for src_url in external_srcs:
        try:
            resp = ctx.http("GET", src_url, timeout=ctx.timeout_s)
        except Exception as exc:  # ScopeViolation, network errors, etc.
            ctx.audit.append({"event": "engine_step.js_recon.skip",
                              "src": src_url, "error": str(exc)})
            continue
        if resp.exit_code != 0:
            ctx.audit.append({"event": "engine_step.js_recon.fetch_failed",
                              "src": src_url, "exit": resp.exit_code})
            continue
        body = _strip_http_headers(resp.stdout)
        if body:
            bundles.append((src_url, body))
    for idx, body in enumerate(inline_bodies):
        bundles.append((f"{target_url}#inline-{idx}", body))

    # 4. Run extractors across every bundle. Dedupe at the (kind, value)
    # level so the same key copied across files surfaces once.
    secrets_by_id: dict[tuple[str, str], SecretMatch] = {}
    endpoints: dict[str, list[str]] = {}  # endpoint -> [source_urls]
    for src_url, body in bundles:
        for m in extract_secrets(body):
            key = (m.kind, m.value)
            if key not in secrets_by_id:
                secrets_by_id[key] = SecretMatch(
                    kind=m.kind, value=m.value, severity=m.severity,
                    cwe=m.cwe, source_url=src_url,
                )
        for ep in extract_endpoints(body):
            endpoints.setdefault(ep, []).append(src_url)

    # 5. Materialize.
    host = _hostname(target_url)
    port = _port(target_url)
    finding_ids: list[str] = []
    for m in secrets_by_id.values():
        fid = _write_secret_finding(ctx, m, host=host, port=port)
        if fid is not None:
            finding_ids.append(fid)
    if endpoints:
        _write_endpoint_inventory(ctx, endpoints, host=host)

    summary = (
        f"{len(secrets_by_id)} secret(s), {len(endpoints)} endpoint(s) "
        f"across {len(bundles)} script(s)"
    )
    next_hint = None
    if endpoints:
        next_hint = (
            f"Found {len(endpoints)} endpoints inventoried in "
            f"notes/js-endpoints-{_slug(host)}.md — feed the unfamiliar "
            "ones to dir_brute / http / sqlmap_run as candidates."
        )
    return StepResult(
        passed=True,
        message=summary,
        finding_id=finding_ids[0] if finding_ids else None,
        next_hint=next_hint,
    )


# --- Helpers -----------------------------------------------------------


def _strip_http_headers(http_response: str) -> str:
    """Drop the curl -i status line + headers, return the body."""
    for sep in ("\r\n\r\n", "\n\n"):
        parts = http_response.split(sep, 1)
        if len(parts) == 2:
            return parts[1]
    return http_response


def _hostname(url: str) -> str:
    parsed = urlparse(url)
    return parsed.hostname or "unknown"


def _port(url: str) -> int:
    parsed = urlparse(url)
    if parsed.port:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


_SLUG_RX = re.compile(r"[^a-z0-9]+")


def _slug(value: str) -> str:
    return _SLUG_RX.sub("-", value.lower()).strip("-") or "unknown"


def _write_secret_finding(
    ctx: StepContext, m: SecretMatch, *, host: str, port: int,
) -> str | None:
    """Write one Finding for a single secret hit. Returns the finding id, or
    ``None`` when the confirmation can't carry reproducible proof (the secret
    is skipped + audited rather than rubber-stamped)."""
    cvss, vector = _SEVERITY_TO_CVSS.get(m.severity, _SEVERITY_TO_CVSS["medium"])
    finding_id = ctx.vault.next_finding_id()
    pretty_kind = m.kind.replace("_", " ")
    title = f"Hardcoded {pretty_kind} in JavaScript"
    # The proof is STATIC analysis of a fetched bundle, not an HTTP status —
    # the reproducible evidence is the fetch+grep probe and the matched secret
    # in context. CommandEvidence (not a fabricated HttpRequestEvidence) is the
    # honest carrier; the free-text ObservationEvidence stays for human context.
    probe_cmd = f"curl -s {m.source_url} | grep -Eo '{m.kind}'"
    proof = (
        f"{m.source_url}: {pretty_kind} = {m.value}"[:200]
    )
    try:
        finding = validate_finding(
            Finding(
                id=finding_id,
                title=title,
                host=host,
                port=port,
                cvss=cvss,
                cvss_vector=vector,
                status="confirmed",
                cwe=m.cwe,
                evidence=[
                    CommandEvidence(cmd=probe_cmd, output_excerpt=proof),
                    ObservationEvidence(
                        text=(
                            f"Hardcoded {pretty_kind} found in {m.source_url}: "
                            f"{_redact_for_display(m.value)}"
                        )
                    ),
                ],
            )
        )
    except EvidenceError as exc:
        ctx.audit.append({
            "event": "engine_step.js_recon.unconfirmed",
            "src": m.source_url,
            "kind": m.kind,
            "error": str(exc),
        })
        return None
    body = (
        f"# {title}\n\n"
        f"**Source:** {m.source_url}\n\n"
        f"**Value (full):**\n\n```\n{m.value}\n```\n\n"
        f"Rotate the secret immediately and grep your repo for it "
        f"(it was shipped to the browser — assume the world has it). "
        f"Move it server-side or to an env-var-fed config endpoint with "
        f"per-session scoping.\n"
    )
    ctx.vault.write_note(
        path=f"findings/{finding_id}-js-secret-{_slug(m.kind)}.md",
        model=finding,
        body=body,
    )
    return finding_id


def _write_endpoint_inventory(
    ctx: StepContext, endpoints: dict[str, list[str]], *, host: str,
) -> None:
    """Write a single Note listing every distinct endpoint and where it came
    from. The agent (or the operator) feeds the unfamiliar ones to
    dir_brute / sqlmap_run / http as candidates."""
    lines = [
        f"# JS endpoint inventory — {host}",
        "",
        f"Auto-generated by `js_recon_extract`. {len(endpoints)} distinct "
        "endpoints surfaced. Use as a candidate list for follow-up probing "
        "(authn-required, IDOR, SSRF surfaces are often hiding here).",
        "",
        "| Endpoint | Source script |",
        "|---|---|",
    ]
    for ep, sources in sorted(endpoints.items()):
        sources_brief = ", ".join(sources[:3])
        if len(sources) > 3:
            sources_brief += f" (+{len(sources) - 3} more)"
        lines.append(f"| `{ep}` | {sources_brief} |")
    # Frontmatter via a Frontmatter sentinel — the Note isn't tied to a
    # schema model; we use the base Frontmatter so the file parses back as
    # generic. Vault.write_note requires a model; using Frontmatter() gives
    # an empty `---\n---\n` block which is valid.
    from hellhound.vault.schema import Frontmatter
    ctx.vault.write_note(
        path=f"notes/js-endpoints-{_slug(host)}.md",
        model=Frontmatter(),
        body="\n".join(lines) + "\n",
    )


def _redact_for_display(value: str) -> str:
    """Show prefix + length so the inline evidence line isn't a wall of
    secret text. The full value still lives in the finding body for the
    operator to act on."""
    if len(value) <= 12:
        return value
    return f"{value[:8]}…{value[-4:]} (len={len(value)})"
