"""param_mining_cascade — discover hidden GET/POST parameters via ffuf.

Pattern: baseline request (no fuzz param) → ffuf with the bundled
`params.txt` wordlist → write a Finding (status='candidate') for each
parameter whose response differs from baseline.

ffuf is pre-installed in the Kali sandbox. The `params.txt` wordlist
(~230 common parameter names: id, user, debug, callback, redirect,
cmd, token, …) is uploaded by `_seed_sandbox_assets` at engagement
start.

Finding shape:
  - status = 'candidate' — a response delta is a STRONG hint but not
    proof of vulnerability. The agent / human triages each entry.
  - cwe   = CWE-200 (Information Exposure) — the hidden parameter
    leaks endpoint surface the developer didn't intend to expose.
    Follow-up exploit (SQLi / auth bypass / SSRF triggered through
    the discovered param) gets its own Finding with a tighter CWE.

Same MVP shape as [[nuclei_run]] — wrap a CLI scanner, parse JSON
output, multi-finding writes. Active follow-up exploitation is the
agent's job, not the cascade's.
"""
import json
import re
import shlex
from typing import Any, Final
from urllib.parse import urlparse

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    Evidence,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
)

_DEFAULT_WORDLIST: Final = "/tmp/hellhound/wordlists/params.txt"
_VALID_METHODS: Final = frozenset({"GET", "POST"})


def _baseline_size_from_curl(stdout: str) -> int | None:
    """Read Content-Length header from a curl -i response, or fall back
    to body byte length when the header is absent.

    Returns None when the response can't be parsed at all (empty,
    no HTTP status line) — caller falls back to running ffuf without
    a size filter (lots of noise, but better than aborting)."""
    if not stdout or not stdout.startswith("HTTP/"):
        return None
    # Header has form 'Content-Length: NNN'. ffuf's filter is
    # body-bytes — Content-Length matches that for non-chunked responses.
    m = re.search(r"^Content-Length:\s*(\d+)\s*$", stdout, re.IGNORECASE | re.MULTILINE)
    if m:
        return int(m.group(1))
    # Fallback: count bytes after the blank line.
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in stdout:
            body = stdout.split(sep, 1)[1]
            return len(body)
    return None


def _build_ffuf_cmd(
    *,
    target: str,
    method: str,
    wordlist: str,
    baseline_size: int | None,
) -> str:
    """Compose the ffuf command. Every operator-provided value goes
    through shlex.quote even when it 'looks safe'."""
    method_u = method.upper()
    if method_u == "GET":
        # Append FUZZ=1 to existing query if present, else start a new query.
        parsed = urlparse(target)
        fuzzed_url = (
            f"{target}&FUZZ=1" if parsed.query
            else f"{target}{'?' if not target.rstrip().endswith('?') else ''}FUZZ=1"
        )
        parts = [
            "ffuf",
            "-u", shlex.quote(fuzzed_url),
            "-w", shlex.quote(wordlist),
            "-of", "json",
            "-noninteractive",
        ]
    else:  # POST
        parts = [
            "ffuf",
            "-u", shlex.quote(target),
            "-w", shlex.quote(wordlist),
            "-X", "POST",
            "-d", shlex.quote("FUZZ=1"),
            "-H", shlex.quote("Content-Type: application/x-www-form-urlencoded"),
            "-of", "json",
            "-noninteractive",
        ]
    if baseline_size is not None:
        parts.extend(["-fs", str(baseline_size)])
    return " ".join(parts)


def _parse_ffuf_results(stdout: str) -> list[dict[str, Any]]:
    """Pull `{param, status, length, url}` per ffuf hit. Tolerates
    malformed JSON / missing input keys (skip the entry instead of
    crashing the cascade)."""
    s = (stdout or "").strip()
    if not s:
        return []
    # ffuf -of json writes a single JSON object, not JSONL. But ffuf
    # also occasionally prints banner text on stdout before the JSON;
    # slice from the first '{' to the last '}' to be defensive.
    start = s.find("{")
    end = s.rfind("}")
    if start == -1 or end <= start:
        return []
    try:
        obj = json.loads(s[start : end + 1])
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(obj, dict):
        return []
    raw_results = obj.get("results")
    if not isinstance(raw_results, list):
        return []
    hits: list[dict[str, Any]] = []
    for entry in raw_results:
        if not isinstance(entry, dict):
            continue
        input_dict = entry.get("input")
        if not isinstance(input_dict, dict):
            continue
        param = input_dict.get("FUZZ")
        if not isinstance(param, str) or not param:
            continue
        hits.append({
            "param": param,
            "url": str(entry.get("url") or ""),
            "status": int(entry.get("status") or 0),
            "length": int(entry.get("length") or 0),
        })
    return hits


def _extract_host_port(url: str) -> tuple[str, int]:
    parsed = urlparse(url)
    host = parsed.hostname or "unknown"
    if parsed.port is not None:
        return host, parsed.port
    return host, 443 if parsed.scheme == "https" else 80


@register_step(
    name="param_mining_cascade",
    description=(
        "Discover hidden GET/POST parameters via ffuf against a target. "
        "Establishes a baseline (no FUZZ), then fuzzes the bundled "
        "params.txt wordlist (~230 common names) and surfaces "
        "responses that differ in size from baseline. Each hit becomes "
        "a Finding with status='candidate' for follow-up triage."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": (
                    "Target URL — e.g. 'https://host/search' for GET, "
                    "'https://host/api/login' for POST."
                ),
            },
            "method": {
                "type": "string",
                "description": "GET (fuzz in query string) or POST (fuzz in body). Default GET.",
            },
            "wordlist": {
                "type": "string",
                "description": (
                    "Path inside the sandbox to a wordlist of param names. "
                    "Default: /tmp/hellhound/wordlists/params.txt (bundled)."
                ),
            },
        },
        "required": ["target"],
    },
    default_timeout_s=300,
)
def step_param_mining_cascade(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", ""))
    if not target:
        return StepResult(passed=False, message="target required")

    method = str(ctx.args.get("method", "GET")).upper()
    if method not in _VALID_METHODS:
        return StepResult(
            passed=False,
            message=f"invalid method {method!r} — must be one of {sorted(_VALID_METHODS)}",
        )

    wordlist = str(ctx.args.get("wordlist") or _DEFAULT_WORDLIST)

    # 1. Baseline request — no FUZZ param. Used to filter ffuf hits by size.
    baseline_cmd_parts = [
        "curl", "-sS", "-i", "--max-time", "10",
        "-X", method,
    ]
    if method == "POST":
        baseline_cmd_parts.extend(["-d", "", "-H", "Content-Type: application/x-www-form-urlencoded"])
    baseline_cmd_parts.append(target)
    baseline_cmd = " ".join(shlex.quote(p) for p in baseline_cmd_parts)
    ctx.scope.check(baseline_cmd)
    baseline_result = ctx.sandbox.execute(baseline_cmd, timeout=15)
    baseline_size = _baseline_size_from_curl(baseline_result.stdout or "")

    # 2. ffuf with the bundled wordlist + the baseline size as -fs filter.
    ffuf_cmd = _build_ffuf_cmd(
        target=target, method=method, wordlist=wordlist,
        baseline_size=baseline_size,
    )
    ctx.scope.check(ffuf_cmd)
    ffuf_result = ctx.sandbox.execute(ffuf_cmd, timeout=ctx.timeout_s)
    hits = _parse_ffuf_results(ffuf_result.stdout or "")

    if not hits:
        return StepResult(
            passed=False,
            message=(
                f"param mining returned 0 hits against {target} "
                f"({wordlist}, baseline_size={baseline_size})"
            ),
        )

    host, port = _extract_host_port(target)
    written: list[str] = []
    first_evidence: list[Evidence] = []
    for hit in hits:
        finding_id = ctx.vault.next_finding_id()
        evidence: list[Evidence] = [
            ObservationEvidence(
                text=(
                    f"param '{hit['param']}' produced a response distinct "
                    f"from baseline (status={hit['status']}, "
                    f"length={hit['length']}, baseline_size={baseline_size})"
                ),
            ),
            HttpRequestEvidence(
                method=method,
                url=hit["url"] or target,
                status=hit["status"] or None,
                excerpt=f"length={hit['length']} (baseline={baseline_size})",
            ),
        ]
        if not first_evidence:
            first_evidence = evidence
        finding = Finding(
            id=finding_id,
            title=f"Hidden parameter '{hit['param']}' on {target}",
            host=host,
            port=port,
            cvss=4.3,  # info exposure baseline; agent uplifts on confirmed exploit
            cwe="CWE-200",
            status="candidate",
            evidence=evidence,
        )
        slug = re.sub(r"[^a-z0-9]+", "-", hit["param"].lower()).strip("-")[:30]
        ctx.vault.write_note(
            path=f"findings/{finding_id}-hidden-param-{slug or 'unknown'}.md",
            model=finding,
            body=(
                f"# Hidden parameter `{hit['param']}` on {target}\n\n"
                f"Discovered by ffuf with the bundled `params.txt` wordlist. "
                f"Baseline response size {baseline_size}; the "
                f"`{hit['param']}=1` response differed (status="
                f"{hit['status']}, length={hit['length']}).\n\n"
                f"## URL\n\n<{hit['url']}>\n\n"
                f"## Triage hints\n\n"
                f"- {hit['status']} status often means the param triggers "
                f"a code path the developer didn't intend to expose.\n"
                f"- Try this param with common payloads: SQLi (`1' OR 1=1--`), "
                f"SSRF (`http://169.254.169.254/`), LFI (`../../../etc/passwd`), "
                f"command injection (`;id`), open redirect (`//evil.test/`).\n"
            ),
        )
        written.append(finding_id)

    return StepResult(
        passed=True,
        evidence=first_evidence,
        finding_id=written[0],
        message=(
            f"discovered {len(hits)} hidden parameter(s) on {target}: "
            f"{', '.join(h['param'] for h in hits[:10])}"
            + ("…" if len(hits) > 10 else "")
        ),
        next_hint=(
            "follow up each hidden param with payloads matching the "
            "behaviour observed: SQLi if the response indicates a DB "
            "error, SSRF if it accepts URL-shaped values, etc. Most "
            "interesting hits have status >= 400 (uncovered an error "
            "path) or much larger length (rendered extra content)."
        ),
    )
