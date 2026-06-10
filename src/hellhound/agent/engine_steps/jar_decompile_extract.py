"""jar_decompile_extract — harvest secrets / version intel from a JAR.

Methods (cheapest / highest-signal first):
  1. resource_scan   — unzip + grep bundled config (*.properties / *.yml /
     *.xml / *.env / *.conf / *.json) for credentials, jdbc URLs, AWS keys,
     private keys. CWE-798.
  2. manifest_inspect — read META-INF/MANIFEST.MF for Implementation-Title /
     -Version → a next_hint to run cve_lookup on the component.
  3. decompile_grep  — decompile *.class with cfr (or procyon), grep the same
     secret patterns in source; falls back to `strings` on the raw bytes so
     the method still yields something on the stock image (no decompiler).

Methods 1-2 need no decompiler — they carry the cascade on the stock image.
Hits are grouped by category, so a JAR leaking ten passwords yields one
CWE-798 finding, not ten.
"""
import re
import secrets
import shlex
from dataclasses import dataclass

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.guards import ScopeViolation
from hellhound.vault.schema import (
    CommandEvidence,
    Evidence,
    Finding,
    ObservationEvidence,
)

# Config-resource globs scanned by resource_scan.
_RESOURCE_INCLUDES = (
    "*.properties", "*.yml", "*.yaml", "*.xml",
    "*.env", "*.conf", "*.ini", "*.json",
)

# Broad alternation handed to the sandbox grep — keep wide so we don't miss
# a secret; precise categorisation happens in Python on the returned lines.
_SECRET_GREP = (
    r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
    r"auth[_-]?token|client[_-]?secret|jdbc:|AKIA[0-9A-Z]{16}|"
    r"BEGIN [A-Z ]*PRIVATE KEY)"
)

# Per-line categorisation, most-severe first. (pattern, category, cwe, cvss).
_LINE_CATEGORIES: tuple[tuple[re.Pattern[str], str, str, float], ...] = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
     "private_key", "CWE-798", 9.1),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "aws_access_key", "CWE-798", 9.1),
    (re.compile(r"(?i)jdbc:[a-z0-9]+://"),
     "db_credential", "CWE-798", 8.6),
    (re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
        r"auth[_-]?token|client[_-]?secret)\b\s*[=:]"),
     "hardcoded_credential", "CWE-798", 8.6),
)

_DEFAULT_CATEGORY: tuple[str, str, float] = ("hardcoded_credential", "CWE-798", 7.0)


@dataclass(frozen=True)
class _JarHit:
    method: str
    category: str
    cwe: str
    cvss: float
    line: str


def _categorize(line: str) -> tuple[str, str, float]:
    for pattern, category, cwe, cvss in _LINE_CATEGORIES:
        if pattern.search(line):
            return category, cwe, cvss
    return _DEFAULT_CATEGORY


def _grep_lines(stdout: str, *, method: str, cap: int = 40) -> list[_JarHit]:
    hits: list[_JarHit] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        category, cwe, cvss = _categorize(line)
        hits.append(_JarHit(
            method=method, category=category, cwe=cwe, cvss=cvss, line=line[:300],
        ))
        if len(hits) >= cap:
            break
    return hits


def _method_resource_scan(ctx: StepContext, *, extracted: str) -> list[_JarHit]:
    includes = " ".join(f"--include={shlex.quote(g)}" for g in _RESOURCE_INCLUDES)
    cmd = (
        f"grep -rEiInH {includes} -- {shlex.quote(_SECRET_GREP)} "
        f"{shlex.quote(extracted)} 2>/dev/null | head -n 80"
    )
    return _grep_lines(ctx.exec(cmd).stdout or "", method="resource_scan")


def _parse_manifest_field(text: str, field: str) -> str | None:
    m = re.search(rf"(?im)^{re.escape(field)}:\s*(.+?)\s*$", text)
    return m.group(1) if m else None


def _method_manifest_inspect(
    ctx: StepContext, *, extracted: str,
) -> tuple[str | None, str | None]:
    mf = shlex.quote(f"{extracted}/META-INF/MANIFEST.MF")
    out = ctx.exec(f"cat {mf} 2>/dev/null").stdout or ""
    return (
        _parse_manifest_field(out, "Implementation-Title"),
        _parse_manifest_field(out, "Implementation-Version"),
    )


def _method_decompile_grep(
    ctx: StepContext, *, jar_path: str, workdir: str,
) -> list[_JarHit]:
    jar = shlex.quote(jar_path)
    dec = shlex.quote(f"{workdir}/decompiled")
    cls = shlex.quote(f"{workdir}/classes")
    grep = shlex.quote(_SECRET_GREP)
    # cfr → procyon → strings fallback (the last works without any decompiler).
    cmd = (
        f"( command -v cfr >/dev/null 2>&1 && mkdir -p {dec} && "
        f"cfr {jar} --outputdir {dec} >/dev/null 2>&1 && "
        f"grep -rEiInH -- {grep} {dec} 2>/dev/null | head -n 80 ) || "
        f"( command -v procyon >/dev/null 2>&1 && mkdir -p {dec} && "
        f"procyon -o {dec} {jar} >/dev/null 2>&1 && "
        f"grep -rEiInH -- {grep} {dec} 2>/dev/null | head -n 80 ) || "
        f"( mkdir -p {cls} && unzip -o -q {jar} -d {cls} >/dev/null 2>&1 && "
        f"find {cls} -name '*.class' -exec strings {{}} + 2>/dev/null | "
        f"grep -EiI -- {grep} 2>/dev/null | head -n 80 )"
    )
    return _grep_lines(ctx.exec(cmd).stdout or "", method="decompile_grep")


def _host_from_ref(ref: str) -> str:
    m = re.search(r"https?://([^:/]+)", ref)
    return m.group(1) if m else "jar"


@register_step(
    name="jar_decompile_extract",
    description=(
        "Decompile / inspect a JAR and harvest hardcoded secrets, DB "
        "credentials, AWS keys and private keys (CWE-798), plus the "
        "Implementation-Version for a cve_lookup follow-up. Args: jar_url "
        "(download, must be in-scope) OR jar_path (already in the sandbox); "
        "optional host / port for the written finding."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "jar_url": {"type": "string"},
            "jar_path": {"type": "string"},
            "host": {"type": "string"},
            "port": {"type": "integer"},
        },
    },
    default_timeout_s=180,
)
def step_jar_decompile_extract(ctx: StepContext) -> StepResult:
    jar_url = str(ctx.args.get("jar_url", "")).strip()
    jar_path = str(ctx.args.get("jar_path", "")).strip()
    if not jar_url and not jar_path:
        return StepResult(passed=False, message="provide jar_url or jar_path")

    workdir = f"/tmp/hellhound/jar_{secrets.token_hex(4)}"
    extracted = f"{workdir}/extracted"

    if jar_url:
        jar_path = f"{workdir}/target.jar"
        dl = (
            f"mkdir -p {shlex.quote(workdir)} && curl -sS -L --max-time 60 "
            f"-o {shlex.quote(jar_path)} {shlex.quote(jar_url)}"
        )
        try:
            ctx.exec(dl)
        except ScopeViolation as exc:
            return StepResult(passed=False, message=f"jar_url out of scope: {exc}")

    # Unzip once for the resource / manifest methods.
    ctx.exec(
        f"mkdir -p {shlex.quote(extracted)} && unzip -o -q "
        f"{shlex.quote(jar_path)} -d {shlex.quote(extracted)} 2>/dev/null || true"
    )

    hits: list[_JarHit] = []
    hits.extend(_method_resource_scan(ctx, extracted=extracted))
    title, version = _method_manifest_inspect(ctx, extracted=extracted)
    hits.extend(_method_decompile_grep(ctx, jar_path=jar_path, workdir=workdir))

    cve_hint: str | None = None
    if title and version:
        cve_hint = f"run cve_lookup(component='{title}', version='{version}')"

    if not hits:
        msg = "no hardcoded secrets found in JAR"
        if title or version:
            msg += f" (manifest: {title or '?'} {version or '?'})"
        return StepResult(passed=False, message=msg, next_hint=cve_hint)

    host = str(ctx.args.get("host") or _host_from_ref(jar_url or jar_path))
    try:
        port = int(ctx.args.get("port") or 0)
    except (TypeError, ValueError):
        port = 0

    by_category: dict[str, list[_JarHit]] = {}
    for h in hits:
        by_category.setdefault(h.category, []).append(h)

    first_finding_id: str | None = None
    written: list[str] = []
    for category, chits in by_category.items():
        cwe = chits[0].cwe
        cvss = max(h.cvss for h in chits)
        lines = "\n".join(h.line for h in chits[:8])
        evidence: list[Evidence] = [
            CommandEvidence(
                cmd=f"grep secrets in JAR ({chits[0].method})",
                output_excerpt=lines[:500],
            ),
            ObservationEvidence(
                text=f"{len(chits)} {category} match(es) in JAR via {chits[0].method}",
            ),
        ]
        fid = ctx.vault.next_finding_id()
        try:
            finding = validate_finding(Finding(
                id=fid,
                title=f"Hardcoded {category.replace('_', ' ')} in JAR",
                host=host,
                port=port,
                cvss=cvss,
                cwe=cwe,
                status="confirmed",
                evidence=evidence,
            ))
        except EvidenceError:
            # No reproducible proof for this category (e.g. an empty grep
            # excerpt) — skip it rather than rubber-stamp a confirmed finding.
            continue
        if first_finding_id is None:
            first_finding_id = fid
        slug = category.replace("_", "-")
        ctx.vault.write_note(
            path=f"findings/{fid}-jar-{slug}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"Extracted from JAR `{jar_url or jar_path}` via "
                f"`{chits[0].method}`.\n\n## Matches\n```\n{lines[:1500]}\n```\n"
            ),
        )
        written.append(category)

    return StepResult(
        passed=True,
        message=(
            f"harvested {len(hits)} secret line(s); "
            f"findings by category: {', '.join(written)}"
        ),
        finding_id=first_finding_id,
        next_hint=cve_hint or (
            "spray recovered credentials with hydra_brute across in-scope services"
        ),
    )
