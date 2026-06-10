"""rest_header_injection — inject hostile headers, flag behavioral changes.

For a target endpoint, get a baseline GET response. Then inject 4 hostile headers
individually (X-Forwarded-For, X-Original-URL, Host, X-Forwarded-Host) and check
whether the response differs from baseline in status, length, Set-Cookie, or Location.
A meaningful difference indicates potential header-trust vulnerability.

Finding: CWE-444 (HTTP Request Smuggling / Header Injection) for most; CWE-290
(Authentication Bypass by Spoofing) for X-Forwarded-For. CVSS 5-7 depending on impact.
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

_INJECTION_HEADERS: tuple[tuple[str, str, str], ...] = (
    # (header_name, header_value, cwe)
    ("X-Forwarded-For", "127.0.0.1", "CWE-290"),
    ("X-Original-URL", "/admin", "CWE-444"),
    ("Host", "evil.com", "CWE-444"),
    ("X-Forwarded-Host", "evil.com", "CWE-444"),
)


# ---------------------------------------------------------------------------
# Internal dataclass
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _ProbeResult:
    header: str
    value: str
    cwe: str
    status: int
    length: int
    has_set_cookie: bool
    location_excerpt: str
    body_excerpt: str
    stdout: str


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_response(http_response: str) -> tuple[int, int, bool, str]:
    """Return (status, body_length, has_set_cookie, location_value)."""
    m = re.search(r"HTTP/[\d.]+\s+(\d+)", http_response)
    status = int(m.group(1)) if m else 0
    has_set_cookie = "set-cookie:" in http_response.lower()
    loc_m = re.search(r"^location:\s*(\S+)", http_response, re.IGNORECASE | re.MULTILINE)
    location = loc_m.group(1) if loc_m else ""
    body_split = re.split(r"\r?\n\r?\n", http_response, maxsplit=1)
    body = body_split[1] if len(body_split) == 2 else ""
    return status, len(body), has_set_cookie, location


def _probe_with_header(
    ctx: StepContext,
    *,
    target: str,
    header: str,
    value: str,
    cwe: str,
) -> _ProbeResult:
    """Send HTTP request with given header; extract response metrics."""
    resp = ctx.http("GET", target, headers={header: value}, timeout=8)
    raw = resp.stdout or ""
    status, length, has_cookie, location = _parse_response(raw)
    return _ProbeResult(
        header=header,
        value=value,
        cwe=cwe,
        status=status,
        length=length,
        has_set_cookie=has_cookie,
        location_excerpt=location,
        body_excerpt=raw[:300],
        stdout=raw,
    )


def _is_meaningful_diff(baseline: _ProbeResult, probe: _ProbeResult) -> str | None:
    """Return a short reason if the probe differs from baseline; else None."""
    if probe.status != baseline.status:
        return f"status changed {baseline.status} → {probe.status}"
    if abs(probe.length - baseline.length) > 100:
        return f"body length delta {probe.length - baseline.length:+d}B"
    if probe.has_set_cookie and not baseline.has_set_cookie:
        return "Set-Cookie header introduced"
    if probe.location_excerpt and probe.value in probe.location_excerpt:
        return f"injected value reflected in Location: {probe.location_excerpt}"
    return None


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


def _severity_for(header: str) -> tuple[float, str]:
    """Return (CVSS score, CVSS vector) based on header type."""
    if header in ("Host", "X-Forwarded-Host"):
        return 7.5, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N"
    # X-Forwarded-For and X-Original-URL
    return 5.3, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"


# ---------------------------------------------------------------------------
# Engine step
# ---------------------------------------------------------------------------


@register_step(
    name="rest_header_injection",
    description=(
        "Inject 4 hostile headers (X-Forwarded-For, X-Original-URL, Host, "
        "X-Forwarded-Host); flag any meaningful response delta vs baseline. "
        "Args: target (URL)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=60,
)
def step_rest_header_injection(ctx: StepContext) -> StepResult:
    """Probe endpoint with hostile headers; flag behavioral changes."""
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    # Baseline first.
    baseline_resp = ctx.http("GET", target, timeout=8)
    bs, bl, bc, bloc = _parse_response(baseline_resp.stdout or "")
    baseline = _ProbeResult(
        header="(baseline)",
        value="",
        cwe="",
        status=bs,
        length=bl,
        has_set_cookie=bc,
        location_excerpt=bloc,
        body_excerpt=(baseline_resp.stdout or "")[:300],
        stdout=baseline_resp.stdout or "",
    )

    findings_written: list[str] = []
    evidence_obs: list[Evidence] = []

    for header, value, cwe in _INJECTION_HEADERS:
        try:
            probe = _probe_with_header(
                ctx, target=target, header=header, value=value, cwe=cwe
            )
        except Exception as exc:
            ctx.audit.append(
                {
                    "event": "engine_step.header_injection.error",
                    "header": header,
                    "error": str(exc),
                }
            )
            continue
        diff = _is_meaningful_diff(baseline, probe)
        if not diff:
            continue
        # Diff = potential vulnerability. The proof is the REAL HTTP response we
        # just fetched — parse its status from stdout instead of fabricating one.
        # Capture BOTH sides of the behavioral diff. The baseline (the "before",
        # normally a 2xx) is the reproducible success response that anchors the
        # finding; the injected probe is the "after". Without the baseline, an
        # after-status of 4xx (e.g. 200→401) couldn't satisfy the evidence bar —
        # and a header-trust finding IS a diff, not a bare denial.
        baseline_evidence: Evidence = HttpRequestEvidence(
            method="GET",
            url=target,
            status=http_status_from(baseline.stdout),
            excerpt=f"baseline (no injected header) → status {baseline.status}",
        )
        evidence: Evidence = HttpRequestEvidence(
            method="GET",
            url=target,
            status=http_status_from(probe.stdout),
            excerpt=f"injected {header}: {value} → {diff}",
        )
        # Severity: Host/X-Forwarded-Host = high; others = medium
        cvss, cvss_vec = _severity_for(header)
        try:
            finding = validate_finding(
                Finding(
                    id=ctx.vault.next_finding_id(),
                    title=f"Header trust on {header} for {target}",
                    host=_extract_host(target),
                    port=_extract_port(target),
                    cvss=cvss,
                    cwe=cwe,
                    cvss_vector=cvss_vec,
                    status="confirmed",
                    evidence=[
                        ObservationEvidence(text=f"{header}={value!r} → {diff}"),
                        baseline_evidence,
                        evidence,
                    ],
                )
            )
        except EvidenceError as exc:
            # No reproducible HTTP status captured (http_status_from -> None):
            # the behavioral delta is real but we cannot prove the response ran.
            # Treat this probe as not-confirmed rather than writing a finding
            # that fails the evidence bar; move on to the next header.
            ctx.audit.append(
                {
                    "event": "engine_step.header_injection.unconfirmed",
                    "header": header,
                    "reason": str(exc),
                }
            )
            continue
        evidence_obs.append(evidence)
        slug = re.sub(r"[^a-z0-9]+", "-", header.lower()).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding.id}-header-{slug}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"Baseline: status={baseline.status}, length={baseline.length}.\n"
                f"Injected `{header}: {value}` → {diff}.\n"
            ),
        )
        findings_written.append(finding.id)

    if findings_written:
        return StepResult(
            passed=True,
            evidence=evidence_obs,
            message=f"{len(findings_written)} header(s) altered behavior",
            finding_id=findings_written[0],
            next_hint="explore each header further: for Host injection check cache, for X-Original-URL try /admin and other restricted paths",
        )
    return StepResult(
        passed=False,
        message=f"no header trust signal across {len(_INJECTION_HEADERS)} probes",
    )
