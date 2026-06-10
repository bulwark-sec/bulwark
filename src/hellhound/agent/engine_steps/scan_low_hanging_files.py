"""scan_low_hanging_files — probe ~30 common-exposure paths in one call.

Replaces the LLM-driven 'try /robots.txt, then /.env, then /backup' loop
with a single tool call. Each 200 response becomes a Finding (severity
varies by path: .git → HIGH, /backup → CRITICAL, robots.txt → INFO).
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
from hellhound.vault.schema import Finding, HttpRequestEvidence


# (path, severity, cwe, title_template). Severity drives the Finding's CVSS.
@dataclass(frozen=True)
class _PathSpec:
    path: str
    severity: str       # critical | high | medium | low | info
    cwe: str
    title: str


_PATH_SPECS: tuple[_PathSpec, ...] = (
    _PathSpec(".git/HEAD", "high", "CWE-538", "Exposed Git repository (.git/HEAD)"),
    _PathSpec(".git/config", "high", "CWE-538", "Exposed Git config"),
    _PathSpec(".gitignore", "low", "CWE-538", "Exposed .gitignore"),
    _PathSpec(".git/logs/HEAD", "high", "CWE-538", "Exposed Git logs"),
    _PathSpec(".env", "critical", "CWE-200", "Exposed .env file"),
    _PathSpec(".env.local", "critical", "CWE-200", "Exposed .env.local"),
    _PathSpec(".env.production", "critical", "CWE-200", "Exposed .env.production"),
    _PathSpec(".npmrc", "medium", "CWE-200", "Exposed .npmrc"),
    _PathSpec("robots.txt", "info", "CWE-200", "robots.txt available"),
    _PathSpec("sitemap.xml", "info", "CWE-200", "sitemap.xml available"),
    _PathSpec(".htaccess", "low", "CWE-538", "Exposed .htaccess"),
    _PathSpec(".htpasswd", "critical", "CWE-200", "Exposed .htpasswd"),
    _PathSpec("backup", "high", "CWE-538", "Exposed /backup directory"),
    _PathSpec("backup.zip", "critical", "CWE-538", "Exposed backup.zip"),
    _PathSpec("backup.tar.gz", "critical", "CWE-538", "Exposed backup.tar.gz"),
    _PathSpec("dump.sql", "critical", "CWE-200", "Exposed dump.sql"),
    _PathSpec("db.sql", "critical", "CWE-200", "Exposed db.sql"),
    _PathSpec("admin", "info", "CWE-200", "admin endpoint reachable"),
    _PathSpec("admin.php", "info", "CWE-200", "admin.php reachable"),
    _PathSpec("administrator", "info", "CWE-200", "administrator endpoint reachable"),
    _PathSpec("wp-admin", "info", "CWE-200", "wp-admin endpoint reachable"),
    _PathSpec("phpinfo.php", "high", "CWE-200", "Exposed phpinfo.php"),
    _PathSpec("server-status", "high", "CWE-200", "Exposed Apache server-status"),
    _PathSpec(".well-known/security.txt", "info", "CWE-200", "security.txt published"),
    _PathSpec("config.json", "high", "CWE-200", "Exposed config.json"),
    _PathSpec("config.yaml", "high", "CWE-200", "Exposed config.yaml"),
    _PathSpec("settings.json", "high", "CWE-200", "Exposed settings.json"),
    _PathSpec("package.json", "low", "CWE-200", "Exposed package.json"),
    _PathSpec("composer.json", "low", "CWE-200", "Exposed composer.json"),
    _PathSpec(".DS_Store", "medium", "CWE-200", "Exposed .DS_Store"),
)
PATHS = tuple(s.path for s in _PATH_SPECS)


_SEVERITY_TO_CVSS: dict[str, tuple[float, str]] = {
    "critical": (9.1, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "high": (7.5, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
    "medium": (5.3, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "low": (3.1, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
    "info": (0.0, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
}


_SOFT404_PROBE = "__bulwark_404_probe__/does-not-exist.xyz"


def _body_after_headers(raw: str) -> str:
    """Return the response body (everything after the header block)."""
    idx = raw.find("\r\n\r\n")
    if idx == -1:
        idx = raw.find("\n\n")
    return raw[idx + 2:] if idx != -1 else raw


def _looks_like_baseline(body: str, baseline: str | None) -> bool:
    """True when a 200 response is really the site's soft-404 / SPA catch-all
    (same page served for every path). Surfaced by a real run against OWASP
    Juice Shop, where every probed path returned 200 + the Angular index."""
    if baseline is None:
        return False
    a, b = _body_after_headers(body).strip(), baseline.strip()
    if a == b:
        return True
    return abs(len(a) - len(b)) <= 16 and a[:256] == b[:256]


@register_step(
    name="scan_low_hanging_files",
    description=(
        "Probe ~30 common-exposure paths (.git, .env, robots.txt, /backup, "
        "phpinfo, server-status, etc.) on a target. Each 200 response becomes "
        "a Finding with severity based on the path's risk class. Args: target (URL)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string"}},
        "required": ["target"],
    },
    default_timeout_s=120,
)
def step_scan_low_hanging_files(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).rstrip("/")
    if not target:
        return StepResult(passed=False, message="target required")

    findings_written: list[str] = []
    evidence_obs: list[HttpRequestEvidence] = []

    # Soft-404 baseline: probe a path that cannot exist. If it returns 200, the
    # site serves a catch-all page (SPA / custom 404) and a bare 200 means
    # nothing — we must compare bodies, not status codes.
    baseline_body: str | None = None
    try:
        base_resp = ctx.http("GET", f"{target}/{_SOFT404_PROBE}", timeout=5)
        if "HTTP/1.1 200" in (base_resp.stdout or "") or "HTTP/2 200" in (base_resp.stdout or ""):
            baseline_body = _body_after_headers(base_resp.stdout or "")
    except Exception:  # baseline is best-effort
        baseline_body = None

    for spec in _PATH_SPECS:
        url = f"{target}/{spec.path}"
        try:
            resp = ctx.http("GET", url, timeout=5)
        except Exception as exc:
            ctx.audit.append({"event": "engine_step.scan_lhf.error",
                              "path": spec.path, "error": str(exc)})
            continue
        body = resp.stdout or ""
        if "HTTP/1.1 200" not in body and "HTTP/2 200" not in body:
            continue
        # Skip the catch-all: a 200 whose body equals the soft-404 baseline is
        # not a real exposure (it's the same page served for every path).
        if _looks_like_baseline(body, baseline_body):
            continue

        # 200 hit → write Finding + accumulate. The status is parsed from the
        # real response we just fetched (never hardcoded) so the evidence is
        # reproducible; a response without a real 'HTTP/x.y NNN' line yields
        # status=None and fails validate_finding below.
        evidence = HttpRequestEvidence(
            method="GET",
            url=url,
            status=http_status_from(body),
            excerpt=_extract_body_excerpt(body)[:200],
        )
        cvss, vector = _SEVERITY_TO_CVSS[spec.severity]
        try:
            finding = validate_finding(Finding(
                id=ctx.vault.next_finding_id(),
                title=spec.title,
                host=_extract_host(target),
                port=_extract_port(target),
                cvss=cvss,
                cwe=spec.cwe,
                cvss_vector=vector,
                status="confirmed",
                evidence=[evidence],
            ))
        except EvidenceError as exc:
            # Evidence isn't reproducible (no real HTTP status) → not a confirmed
            # hit. Record the failed attempt and move on to the next path.
            ctx.audit.append({"event": "engine_step.scan_lhf.unconfirmed",
                              "path": spec.path, "error": str(exc)})
            continue
        evidence_obs.append(evidence)
        slug = re.sub(r"[^a-z0-9]+", "-", spec.path.lower()).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding.id}-lhf-{slug}.md",
            model=finding,
            body=f"# {finding.title}\n\nGET {url} → 200\n\n```\n{evidence.excerpt}\n```\n",
        )
        findings_written.append(finding.id)

    if findings_written:
        return StepResult(
            passed=True,
            evidence=list(evidence_obs),
            message=f"{len(findings_written)} hits across {len(_PATH_SPECS)} probed paths",
            finding_id=findings_written[0],
            next_hint=f"All findings written: {', '.join(findings_written)}",
        )
    return StepResult(
        passed=False,
        message=f"no hits across {len(_PATH_SPECS)} probed paths",
    )


def _extract_body_excerpt(http_response: str) -> str:
    parts = http_response.split("\r\n\r\n", 1)
    if len(parts) < 2:
        parts = http_response.split("\n\n", 1)
    return parts[1] if len(parts) == 2 else ""


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80
