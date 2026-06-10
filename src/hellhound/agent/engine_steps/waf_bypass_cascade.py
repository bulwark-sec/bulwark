"""waf_bypass_cascade — when a payload trips a WAF, iterate a curated
cascade of mutations until one passes, then memoize the winner in the
cross-engagement WAF-bypasses store.

The engine differentiator: BULWARK has a lessons memory that no other
autonomous pentest agent has. This step is what wires it for WAFs ─
every successful bypass becomes a future first-try, so the second time
the agent hits Cloudflare on a different engagement, it tries the known
working technique before re-discovering it.

Inputs (args):
- ``target_url`` (required) — URL where the payload should be sent.
- ``original_payload`` (required) — the payload the LLM already tried
  and got blocked on.
- ``payload_kind`` — coarse class (sqli / xss / lfi / cmdi / generic),
  used as the second key of the recall index. Defaults to "generic".
- ``param`` — query-string parameter name (default "q") under which the
  payload is injected.

Pipeline:
1. Probe the URL with the original payload. If the response isn't a
   WAF-block (200, or 4xx without WAF signature), return passed=False
   "not blocked" — nothing to bypass.
2. Detect the WAF from the block response.
3. Check the recall store at ``<engagements_dir>/waf_bypasses.jsonl``.
   If a prior bypass exists for this ``(waf, payload_kind)``, try that
   technique FIRST.
4. Iterate the remaining catalog in order. Send each variant; first one
   to come back NOT blocked wins.
5. On success: append to the bypasses store, return passed=True with
   the technique name + working payload.
6. On total failure: passed=False with the WAF id (the cascade isn't
   exhaustive — the next agent step can still try harder).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import quote

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.exploit.waf_bypass import (
    apply_bypass,
    bypass_names,
)
from hellhound.exploit.waf_detect import detect_waf, is_waf_blocked
from hellhound.lessons.waf_store import WafBypass, recall_bypass, write_waf_bypass


@register_step(
    name="waf_bypass_cascade",
    description=(
        "Given a payload that got blocked by a WAF, iterate a cascade of "
        "common bypass techniques (URL/double encoding, mixed case, inline "
        "comments, tab separator, null byte, unicode overlong, paren wrap, "
        "newline inject) and return the first variant the target accepts. "
        "Successful bypasses are remembered in waf_bypasses.jsonl keyed by "
        "(waf_signature, payload_kind) and tried first on future engagements. "
        "Args: target_url (required), original_payload (required), "
        "payload_kind (sqli / xss / lfi / cmdi / generic; default generic), "
        "param (query param name; default 'q')."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target_url": {"type": "string"},
            "original_payload": {"type": "string"},
            "payload_kind": {"type": "string"},
            "param": {"type": "string"},
        },
        "required": ["target_url", "original_payload"],
    },
    default_timeout_s=120,
)
def step_waf_bypass_cascade(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target_url", "")).strip()
    if not target:
        return StepResult(passed=False, message="target_url required")
    original = str(ctx.args.get("original_payload", ""))
    if not original:
        return StepResult(passed=False, message="original_payload required")
    payload_kind = str(ctx.args.get("payload_kind") or "generic")
    param = str(ctx.args.get("param") or "q")

    # 1. Probe with the original payload to confirm a WAF block.
    initial = _send(ctx, target, original, param=param)
    if not is_waf_blocked(
        status=initial.status, headers=initial.headers, body=initial.body,
    ):
        return StepResult(
            passed=False,
            message=(
                "original payload is not blocked by a WAF "
                f"(status={initial.status}) — nothing to bypass"
            ),
        )

    # 2. Identify the WAF (guaranteed non-None at this point — is_waf_blocked
    # already required a signature).
    waf_id = detect_waf(headers=initial.headers, body=initial.body) or "unknown"

    # 3. Build the try-order: remembered technique (if any) first, then
    # the rest of the catalog in registry order, skipping duplicates.
    store_path = _store_path(ctx)
    try_order: list[str] = []
    remembered = recall_bypass(
        store_path, waf_signature=waf_id, payload_kind=payload_kind,
    )
    if remembered is not None and remembered.technique in set(bypass_names()):
        try_order.append(remembered.technique)
    for name in bypass_names():
        if name not in try_order:
            try_order.append(name)

    # 4. Cascade.
    for technique in try_order:
        variant = apply_bypass(technique, original)
        resp = _send(ctx, target, variant, param=param)
        if not is_waf_blocked(
            status=resp.status, headers=resp.headers, body=resp.body,
        ):
            # 5. Win — remember it.
            try:
                write_waf_bypass(store_path, WafBypass(
                    waf_signature=waf_id,
                    technique=technique,
                    payload_kind=payload_kind,
                    example_payload=variant,
                    engagement=_engagement_name(ctx),
                    ts=datetime.now(tz=UTC).isoformat(),
                ))
            except OSError as exc:
                ctx.audit.append({"event": "engine_step.waf_bypass.store_error",
                                  "error": str(exc)})
            return StepResult(
                passed=True,
                message=(
                    f"bypass found for {waf_id} ({payload_kind}): "
                    f"technique={technique}"
                ),
                next_hint=(
                    f"Working payload (technique={technique}): {variant} — "
                    "use this shape for follow-up exploitation. The bypass "
                    "is remembered in waf_bypasses.jsonl for future runs."
                ),
            )

    return StepResult(
        passed=False,
        message=(
            f"all {len(try_order)} bypass techniques blocked by {waf_id} "
            f"({payload_kind}) — try a manual variant or another WAF angle"
        ),
    )


# --- Internals --------------------------------------------------------


@dataclass(frozen=True)
class _Probe:
    status: int
    headers: dict[str, str]
    body: str


def _send(
    ctx: StepContext, target: str, payload: str, *, param: str,
) -> _Probe:
    """Send the payload under ``?param=`` and parse the curl -i response."""
    sep = "&" if "?" in target else "?"
    url = f"{target}{sep}{param}={quote(payload, safe='')}"
    resp = ctx.http("GET", url, timeout=ctx.timeout_s)
    return _parse_curl_response(resp.stdout)


_STATUS_RX = re.compile(r"^HTTP/[\d.]+\s+(\d+)")


def _parse_curl_response(raw: str) -> _Probe:
    """Pull (status, headers, body) out of a curl -i response."""
    if not raw:
        return _Probe(status=0, headers={}, body="")
    head, _, body = raw.partition("\r\n\r\n")
    if not head:
        head, _, body = raw.partition("\n\n")
    lines = [line for line in head.splitlines() if line.strip()]
    status = 0
    headers: dict[str, str] = {}
    for i, line in enumerate(lines):
        if i == 0:
            m = _STATUS_RX.match(line)
            if m:
                status = int(m.group(1))
            continue
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip()] = v.strip()
    return _Probe(status=status, headers=headers, body=body)


def _store_path(ctx: StepContext) -> Path:
    """The cross-engagement bypasses file at ``<engagements_dir>/waf_bypasses.jsonl``.

    Falls back to the vault root if the parent chain isn't accessible
    (engine-step tests that mock vault.root).
    """
    try:
        return ctx.vault.root.parent.parent / "waf_bypasses.jsonl"
    except (AttributeError, TypeError):
        return Path("waf_bypasses.jsonl")


def _engagement_name(ctx: StepContext) -> str:
    """Best-effort engagement name from the vault path; empty on failure."""
    try:
        return str(ctx.vault.root.parent.name)
    except (AttributeError, TypeError):
        return ""
