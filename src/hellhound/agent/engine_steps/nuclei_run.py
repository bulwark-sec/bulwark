"""nuclei_run — wrap the `nuclei` CLI (ProjectDiscovery) as an engine-step.

The Kali sandbox baked nuclei + its template store at image-build time
(see docker/Dockerfile.kali §ProjectDiscovery and §`-update-templates`).
This step:

  - builds a `nuclei -u <target> [-t <dir>] [-severity ...] [-tags ...]
    -jsonl -no-color -silent` command,
  - executes it in the sandbox,
  - parses JSON-Lines output (each line = one template detection),
  - writes one Finding per detection with status='confirmed' (nuclei
    only emits on actual matches).

Two natural callers:
  1. The agent picks a target and runs nuclei with the bundled
     ProjectDiscovery templates (broad-spectrum scan).
  2. The auto-template generator (see [[nuclei_templates]]) drops a
     per-engagement templates dir derived from confirmed findings; the
     agent re-runs this step against the same target later in the
     engagement (or in a re-test 6 months on) to regression-check that
     fixes actually shipped.
"""
import json
import re
import shlex
from typing import Any, Final

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    CommandEvidence,
    Evidence,
    Finding,
    ObservationEvidence,
)

_VALID_SEVERITIES: Final = frozenset(
    {"info", "low", "medium", "high", "critical"}
)

# Severity ordering (info=0 to critical=4) — used to filter by min_severity.
_SEVERITY_ORDER: Final[dict[str, int]] = {
    "info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4,
}

# Per-severity CVSS — kept conservative. nuclei templates often include
# explicit CVSS but the JSONL field shape varies across template versions;
# this fallback ensures every Finding has a usable score.
_SEVERITY_CVSS: Final[dict[str, float]] = {
    "info": 0.0,
    "low": 3.1,
    "medium": 5.3,
    "high": 7.5,
    "critical": 9.8,
}


def _severity_to_cvss(sev: str | None) -> float:
    if not isinstance(sev, str):
        return _SEVERITY_CVSS["medium"]
    s = sev.lower().strip()
    return _SEVERITY_CVSS.get(s, _SEVERITY_CVSS["medium"])


def _build_nuclei_cmd(
    *,
    target: str,
    templates_dir: str | None,
    severity: str | None,
    tags: str | None,
) -> str:
    """Compose the nuclei command — every user-controlled value goes
    through shlex.quote, even when it 'looks safe', so a future caller
    passing operator-input from a config file can't smuggle shell."""
    parts = [
        "nuclei",
        "-u", shlex.quote(target),
        "-jsonl",
        "-no-color",
        "-silent",
    ]
    if templates_dir:
        parts.extend(["-t", shlex.quote(templates_dir)])
    if severity:
        parts.extend(["-severity", shlex.quote(severity)])
    if tags:
        parts.extend(["-tags", shlex.quote(tags)])
    return " ".join(parts)


def _parse_jsonl(stdout: str) -> list[dict[str, Any]]:
    """Parse JSON-Lines output. Skip blanks + lines that aren't dicts.

    nuclei occasionally interleaves warning text with JSONL when the
    target is misbehaving — tolerate corrupted lines, don't crash."""
    out: list[dict[str, Any]] = []
    for line in (stdout or "").splitlines():
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except (json.JSONDecodeError, ValueError):
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _extract_cwe(match: dict[str, Any]) -> str | None:
    """Pull the first CWE-NNN from info.classification.cwe-id (a list)."""
    info = match.get("info") or {}
    if not isinstance(info, dict):
        return None
    cls = info.get("classification") or {}
    if not isinstance(cls, dict):
        return None
    cwes = cls.get("cwe-id")
    if not isinstance(cwes, list):
        return None
    for c in cwes:
        if isinstance(c, str) and re.match(r"^CWE-\d+$", c):
            return c
    return None


def _extract_host_port(matched_at: str) -> tuple[str, int]:
    """Extract host + port from a nuclei `matched-at` URL."""
    m = re.match(r"https?://([^:/]+)(?::(\d+))?", matched_at)
    if not m:
        return "unknown", 443
    host = m.group(1)
    port_s = m.group(2)
    if port_s:
        return host, int(port_s)
    return host, 443 if matched_at.startswith("https://") else 80


def _finding_from_match(
    match: dict[str, Any],
    *,
    finding_id: str,
    cmd: str,
) -> tuple[Finding, str]:
    """Turn one nuclei detection into a (Finding, body) pair.

    nuclei is a scanner, not an HTTP client we drive directly: its output is
    a JSONL command result, not a curl ``-i`` response body, so there is no
    real ``HTTP/x.y NNN`` status line in scope to parse. The reproducible
    proof is the nuclei invocation plus the exact detection line it emitted —
    so confirmation rides on a CommandEvidence, not a fabricated
    HttpRequestEvidence(status=200).
    """
    info = match.get("info") or {}
    template_id = str(match.get("template-id") or "unknown")
    name = str(info.get("name") or template_id)
    severity = str(info.get("severity") or "medium").lower()
    matched_at = str(match.get("matched-at") or match.get("host") or "")
    host, port = _extract_host_port(matched_at)
    cwe = _extract_cwe(match)
    cvss = _severity_to_cvss(severity)

    extracted = match.get("extracted-results")
    extract_text = ""
    if isinstance(extracted, list) and extracted:
        extract_text = ", ".join(str(e) for e in extracted[:5])

    # The raw detection line nuclei actually printed — the smoking gun a
    # re-run reproduces. json.dumps gives a stable, replayable excerpt.
    detection_line = json.dumps(match, sort_keys=True, default=str)

    evidence: list[Evidence] = [
        ObservationEvidence(
            text=(
                f"nuclei template {template_id} matched at {matched_at}"
                + (f" — extracted: {extract_text}" if extract_text else "")
            ),
        ),
        CommandEvidence(
            cmd=cmd,
            output_excerpt=detection_line[:200],
        ),
    ]

    finding = validate_finding(
        Finding(
            id=finding_id,
            title=f"[nuclei] {name} ({template_id})",
            host=host,
            port=port,
            cvss=cvss,
            cwe=cwe,
            status="confirmed",
            evidence=evidence,
        )
    )
    body = (
        f"# {finding.title}\n\n"
        f"Detected by nuclei template `{template_id}` "
        f"(severity={severity}).\n\n"
        f"## Matched at\n\n<{matched_at}>\n\n"
    )
    if extract_text:
        body += f"## Extracted\n\n```\n{extract_text}\n```\n\n"
    info_desc = info.get("description")
    if isinstance(info_desc, str) and info_desc:
        body += f"## Description (from template)\n\n{info_desc.strip()}\n"
    return finding, body


@register_step(
    name="nuclei_run",
    description=(
        "Run the nuclei vulnerability scanner against a target. "
        "Args: target (URL or host); optional templates_dir, severity "
        "(info/low/medium/high/critical, comma-sep filter), tags, "
        "min_severity (drop detections below this severity)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "templates_dir": {
                "type": "string",
                "description": (
                    "Path inside the sandbox to a custom templates dir. "
                    "Omit to use the pre-installed ProjectDiscovery set."
                ),
            },
            "severity": {
                "type": "string",
                "description": (
                    "Filter at the nuclei CLI level (server-side). "
                    "Comma-separated subset of "
                    "info,low,medium,high,critical."
                ),
            },
            "tags": {
                "type": "string",
                "description": "Comma-separated tag filter (e.g. cve,rce).",
            },
            "min_severity": {
                "type": "string",
                "description": (
                    "Filter at the ingest level — detections strictly "
                    "below this severity become noise and are dropped "
                    "before writing Findings."
                ),
            },
        },
        "required": ["target"],
    },
    default_timeout_s=600,
)
def step_nuclei_run(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    templates_dir = ctx.args.get("templates_dir")
    if templates_dir is not None and not isinstance(templates_dir, str):
        templates_dir = None
    severity = ctx.args.get("severity")
    if severity is not None and not isinstance(severity, str):
        severity = None
    if severity:
        for s in severity.split(","):
            if s.strip().lower() not in _VALID_SEVERITIES:
                return StepResult(
                    passed=False,
                    message=(
                        f"invalid severity {s!r} — must be one of "
                        f"{sorted(_VALID_SEVERITIES)}"
                    ),
                )
    tags = ctx.args.get("tags")
    if tags is not None and not isinstance(tags, str):
        tags = None

    min_severity_raw = ctx.args.get("min_severity")
    if isinstance(min_severity_raw, str) and min_severity_raw.lower() in _VALID_SEVERITIES:
        min_floor = _SEVERITY_ORDER[min_severity_raw.lower()]
    else:
        min_floor = -1  # no floor → keep everything nuclei emits

    cmd = _build_nuclei_cmd(
        target=target,
        templates_dir=templates_dir,
        severity=severity,
        tags=tags,
    )
    ctx.scope.check(cmd)
    result = ctx.sandbox.execute(cmd, timeout=ctx.timeout_s)
    matches = _parse_jsonl(result.stdout or "")

    if not matches:
        return StepResult(
            passed=False,
            message=f"nuclei returned 0 matches against {target}",
        )

    written: list[str] = []
    first_evidence: list[Evidence] = []
    kept = 0
    skipped_unprovable = 0
    for match in matches:
        sev = str((match.get("info") or {}).get("severity") or "medium").lower()
        if _SEVERITY_ORDER.get(sev, 2) < min_floor:
            continue
        finding_id = ctx.vault.next_finding_id()
        try:
            finding, body = _finding_from_match(
                match, finding_id=finding_id, cmd=cmd
            )
        except EvidenceError:
            # A detection we can't back with reproducible proof must never be
            # written as confirmed — drop it rather than rubber-stamp it.
            skipped_unprovable += 1
            continue
        kept += 1
        if not first_evidence:
            first_evidence = list(finding.evidence)
        slug = re.sub(r"[^a-z0-9]+", "-", str(match.get("template-id") or "x")).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding_id}-nuclei-{slug[:60]}.md",
            model=finding,
            body=body,
        )
        written.append(finding_id)

    if not written:
        return StepResult(
            passed=False,
            message=(
                f"nuclei returned {len(matches)} match(es) but none were "
                f"written — below min_severity={ctx.args.get('min_severity')!r} "
                f"or unprovable (dropped {skipped_unprovable})"
            ),
        )

    written_msg = f"nuclei wrote {kept} finding(s) for {target}"
    if skipped_unprovable:
        written_msg += f" ({skipped_unprovable} dropped — unprovable)"
    return StepResult(
        passed=True,
        evidence=first_evidence,
        finding_id=written[0],
        message=written_msg,
        next_hint=(
            "for high/critical findings, validate manually with http/browser "
            "before reporting — nuclei templates sometimes fire on "
            "lookalikes (404 body matching a vuln signature, etc.)"
        ),
    )
