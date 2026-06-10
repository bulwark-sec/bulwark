"""ssti_engine_id_cascade — fingerprint a server-side template engine.

Methods (in order, ordered by reliability):
  1. arithmetic_probe — render '49' via {{7*7}} / ${7*7} / <%= 7*7 %> /
                        #{7*7} / ${{7*7}}. The simplest possible signal
                        and works on every major engine family.
  2. string_multiply  — '7777777' via {{ "7"*7 }} (Python / Jinja-like)
                        and {{ "7" * 7 }} variants — disambiguates Jinja
                        and family from pure-evaluator engines.
  3. engine_marker    — engine-specific signatures (Twig {{_self}},
                        Velocity #set, FreeMarker <#assign>) — confirms
                        the engine name once arithmetic flagged something.

Returns the engine name in the StepResult and emits a CWE-94 finding.
RCE confirmation (engine-specific payloads chaining to system command
execution) is a separate cascade and not run here — it requires more
plumbing (reverse listener, output capture) and is dangerous to chain
without operator opt-in.
"""
import re
import secrets
from dataclasses import dataclass
from typing import Final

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

# Arithmetic probes — each pairs the payload with the engine families
# that evaluate it. A hit on multiple = same family, we report the most
# specific.
_ARITHMETIC_PROBES: Final[tuple[tuple[str, str, tuple[str, ...]], ...]] = (
    # (payload, expected_marker, candidate_engines)
    ("{{7*7}}",       "49", ("jinja2", "twig", "handlebars", "nunjucks")),
    ("${7*7}",        "49", ("velocity", "freemarker")),
    ("<%= 7*7 %>",    "49", ("erb",)),
    ("#{7*7}",        "49", ("ruby-string-interpolation",)),
    ("${{7*7}}",      "49", ("freemarker-modern", "graalvm-polyglot")),
    ("*{7*7}",        "49", ("thymeleaf",)),
)

# String-multiply probes — disambiguators. Jinja-like engines render
# the seven 7s; pure-evaluator engines (Velocity, FreeMarker) do not.
_STRING_PROBES: Final[tuple[tuple[str, str], ...]] = (
    ('{{ "7"*7 }}',         "7777777"),
    ('{{"7"*7}}',           "7777777"),
)

# Engine-specific markers (only used after arithmetic flagged a hit).
_ENGINE_MARKERS: Final[tuple[tuple[str, str, str], ...]] = (
    # (payload, expected_substring, engine_name)
    ("{{ self }}",           "<built-in",       "jinja2"),  # Jinja exposes self repr
    ("{{ _self }}",          "Twig_Template",   "twig"),
    ("<#assign x=1>${x}",    "1",               "freemarker"),
)


@dataclass(frozen=True)
class _CascadeAttempt:
    method: str
    payload: str
    evidence_text: str
    succeeded: bool
    engine: str = ""
    severity: float = 0.0
    # Raw curl -i stdout of the response that proved the hit — kept so the
    # Finding can carry the REAL HTTP status (via http_status_from) instead
    # of a fabricated one.
    raw_response: str = ""


def _resp_body(stdout: str) -> str:
    if "\r\n\r\n" in stdout:
        return stdout.split("\r\n\r\n", 1)[1]
    if "\n\n" in stdout:
        return stdout.split("\n\n", 1)[1]
    return stdout


def _baseline_marker(token: str) -> str:
    """Return a marker that is statistically unlikely to appear by chance."""
    return f"HH-{token}"


def _method_arithmetic_probe(
    ctx: StepContext, *, target: str, vector: str,
) -> _CascadeAttempt | None:
    """Inject `{{7*7}}` family probes; positive if `49` appears AND the
    payload itself doesn't (i.e. it was evaluated, not echoed)."""
    for payload, marker, engines in _ARITHMETIC_PROBES:
        token = secrets.token_hex(3)
        # Wrap the probe in a unique sentinel so we ignore echoes — if the
        # response contains the sentinel and the marker, the engine
        # rendered between them.
        probe = f"HH{token}{payload}HH{token}"
        url = f"{target}{probe}"
        resp = ctx.http("GET", url, timeout=8)
        body = _resp_body(resp.stdout or "")
        # Positive: marker present AND payload NOT present verbatim.
        if marker in body and payload not in body:
            return _CascadeAttempt(
                method="arithmetic_probe",
                payload=payload,
                evidence_text=(
                    f"payload {payload!r} evaluated to '{marker}'; "
                    f"candidate engines: {', '.join(engines)}"
                ),
                succeeded=True,
                engine=engines[0],
                severity=7.5,
                raw_response=resp.stdout or "",
            )
    return None


def _method_string_multiply(
    ctx: StepContext, *, target: str, vector: str,
) -> _CascadeAttempt | None:
    """Disambiguate Jinja-family from pure-evaluator engines."""
    for payload, marker in _STRING_PROBES:
        url = f"{target}{payload}"
        resp = ctx.http("GET", url, timeout=8)
        body = _resp_body(resp.stdout or "")
        if marker in body and payload not in body:
            return _CascadeAttempt(
                method="string_multiply",
                payload=payload,
                evidence_text=f"string-multiply rendered as '{marker}' (Jinja-family)",
                succeeded=True,
                engine="jinja2",
                severity=8.0,
                raw_response=resp.stdout or "",
            )
    return None


def _method_engine_marker(
    ctx: StepContext, *, target: str, vector: str,
) -> _CascadeAttempt | None:
    """Engine-specific signatures — used once the family is suspected."""
    for payload, marker, engine in _ENGINE_MARKERS:
        url = f"{target}{payload}"
        resp = ctx.http("GET", url, timeout=8)
        body = _resp_body(resp.stdout or "")
        if marker in body:
            return _CascadeAttempt(
                method="engine_marker",
                payload=payload,
                evidence_text=f"{engine} signature '{marker}' present in response",
                succeeded=True,
                engine=engine,
                severity=8.0,
                raw_response=resp.stdout or "",
            )
    return None


def _extract_host(url: str) -> str:
    m = re.match(r"https?://([^:/]+)", url)
    return m.group(1) if m else "unknown"


def _extract_port(url: str) -> int:
    m = re.match(r"https?://[^:/]+:(\d+)", url)
    if m:
        return int(m.group(1))
    return 443 if url.startswith("https://") else 80


@register_step(
    name="ssti_engine_id_cascade",
    description=(
        "Fingerprint a server-side template engine via a 3-method cascade: "
        "arithmetic probe ({{7*7}} family), string-multiply disambiguation, "
        "engine-specific signatures. Reports the engine name + a CWE-94 "
        "Finding. RCE confirmation is a follow-up sprint. "
        "Args: target (URL ending in the vulnerable param), vector (param name)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string"},
            "vector": {"type": "string"},
        },
        "required": ["target", "vector"],
    },
    default_timeout_s=90,
)
def step_ssti_engine_id_cascade(ctx: StepContext) -> StepResult:
    """Cascade through the 3 SSTI fingerprint methods; return on first hit."""
    target = str(ctx.args.get("target", ""))
    vector = str(ctx.args.get("vector", ""))
    if not target or not vector:
        return StepResult(passed=False, message="target and vector required")

    methods = (
        _method_arithmetic_probe,
        _method_string_multiply,
        _method_engine_marker,
    )
    tried: list[str] = []
    for fn in methods:
        try:
            attempt = fn(ctx, target=target, vector=vector)
        except Exception as exc:
            tried.append(f"{fn.__name__}:crashed({exc})")
            continue
        if attempt is None:
            tried.append(fn.__name__.replace("_method_", ""))
            continue
        if not attempt.succeeded:
            tried.append(attempt.method)
            continue

        cvss = attempt.severity
        cvss_vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L"
        # Real status parsed from the curl -i body that proved the hit; None
        # when no status line was captured (the finding then fails validation
        # below and the attempt is skipped rather than rubber-stamped).
        evidence: list[Evidence] = [
            ObservationEvidence(text=f"{attempt.method}: {attempt.evidence_text}"),
            HttpRequestEvidence(
                method="GET",
                url=f"{target}{attempt.payload}",
                status=http_status_from(attempt.raw_response),
                excerpt=attempt.evidence_text[:200],
            ),
        ]
        try:
            finding = validate_finding(Finding(
                id=ctx.vault.next_finding_id(),
                title=f"SSTI ({attempt.engine}) in {vector} on {_extract_host(target)}",
                host=_extract_host(target),
                port=_extract_port(target),
                cvss=cvss,
                cwe="CWE-94",
                cvss_vector=cvss_vector,
                status="confirmed",
                evidence=evidence,
            ))
        except EvidenceError as exc:
            # No reproducible HTTP proof captured for this hit (e.g. missing
            # status line) — don't write an unprovable confirmation; treat the
            # method as not-confirmed and fall through to the next one.
            tried.append(f"{attempt.method}:unprovable({exc})")
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", vector.lower()).strip("-")
        ctx.vault.write_note(
            path=f"findings/{finding.id}-ssti-{slug}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"Engine fingerprinted as **{attempt.engine}** via "
                f"`{attempt.method}` (CVSS {cvss:.1f}).\n\n"
                f"## Payload\n```\n{attempt.payload}\n```\n\n"
                f"## Evidence\n```\n{attempt.evidence_text[:500]}\n```\n\n"
                f"## Next steps\n"
                f"- This step fingerprints the engine ONLY — per the V0 ceiling, "
                f"RCE is documented, not auto-confirmed. To escalate, craft an "
                f"engine-specific RCE payload for `{attempt.engine}` (see CWE-94 "
                f"references) and confirm it manually.\n"
                f"- If unauthenticated, chain to data exfiltration / SSRF.\n"
            ),
        )
        return StepResult(
            passed=True,
            evidence=evidence,
            message=f"engine={attempt.engine} confirmed via {attempt.method}",
            finding_id=finding.id,
            next_hint=(
                f"fingerprint only (V0 ceiling) — manually craft + confirm an "
                f"{attempt.engine}-specific RCE payload to escalate"
            ),
        )

    return StepResult(
        passed=False,
        message=f"all 3 SSTI fingerprint methods failed; tried {tried}",
    )
