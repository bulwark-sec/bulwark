"""tool_helpers · brute helpers (split out of the 1139-line module)."""
import json
import re
import shlex
from typing import Any

from hellhound.agent.tool_helpers.web import _truncate_execute_output

_DEFAULT_WORDLIST = "/tmp/hellhound/wordlists/common.txt"

# hydra_brute hard limits. The default is intentionally tiny (10 total
# attempts) so a misfire doesn't lock accounts. The hard cap (50) is the
# absolute ceiling; anything more requires the operator to write a
# candidate finding documenting the credential brute as a known plan,
# not run it.

_HYDRA_DEFAULT_MAX = 10

_HYDRA_HARD_MAX = 50

# Sentinel that lets the http tool ask curl for the request timing
# without polluting the body. ``-w`` writes after the body, so we add a
# unique marker we can split on.

def _build_sqlmap_cmd(
    *,
    url: str,
    data: str | None,
    cookie: str | None,
    level: int,
    risk: int,
) -> str:
    """Construct a non-interactive sqlmap command line.

    --batch (no prompts) + --random-agent (looks less like sqlmap)
    + --output-dir=/tmp/sqlmap-out (don't pollute the home dir).
    Level/risk are clamped to safe ranges.
    """
    level = max(1, min(5, level))
    risk = max(1, min(3, risk))
    parts = [
        "sqlmap", "--batch", "--random-agent",
        f"--level={level}", f"--risk={risk}",
        "--output-dir=/tmp/sqlmap-out",
        "-u", shlex.quote(url),
    ]
    if data is not None:
        parts.extend(["--data", shlex.quote(data)])
    if cookie is not None:
        parts.extend(["--cookie", shlex.quote(cookie)])
    return " ".join(parts)

def _parse_sqlmap_output(output: str) -> dict[str, Any]:
    """Pull the structured signal out of sqlmap's verbose output.

    sqlmap emits human-readable lines with markers like ``Parameter: q``,
    ``Type: boolean-based blind``, ``Payload: ...``, ``back-end DBMS: ...``.
    We grep for those rather than parsing the (optional) sqlmap JSON
    output — fewer flags, more reliable across sqlmap versions.
    """
    vulnerable = False
    parameter: str | None = None
    technique: str | None = None
    payload: str | None = None
    db_type: str | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        # sqlmap signals injection via "Parameter: <name>" followed by Type:/Payload:
        # We keep the FIRST type/payload (most actionable; later ones are
        # alternative confirmations sqlmap also tested).
        if line.startswith("Parameter:") and parameter is None:
            vulnerable = True
            parameter = line.split(":", 1)[1].strip()
        elif line.startswith("Type:") and vulnerable and technique is None:
            technique = line.split(":", 1)[1].strip()
        elif line.startswith("Payload:") and vulnerable and payload is None:
            payload = line.split(":", 1)[1].strip()
        elif "back-end DBMS:" in line and db_type is None:
            db_type = line.split("back-end DBMS:", 1)[1].strip()

    return {
        "vulnerable": vulnerable,
        "parameter": parameter,
        "technique": technique,
        "payload": payload,
        "db_type": db_type,
        "raw_excerpt": _truncate_execute_output(output),
    }


# --- dir_brute -----------------------------------------------------------

def _build_dir_brute_cmd(
    *,
    target: str,
    wordlist_path: str,
    extensions: list[str],
    threads: int,
) -> str:
    """Construct an ffuf command line that prints JSONL hits to stdout."""
    threads = max(1, min(50, threads))
    base = target.rstrip("/")
    parts = [
        "ffuf",
        "-w", shlex.quote(wordlist_path),
        "-u", shlex.quote(f"{base}/FUZZ"),
        "-t", str(threads),
        "-mc", "200,301,302,401,403",  # status codes worth surfacing
        "-of", "json",
        "-o", "/tmp/ffuf-out.json",
        "-s",  # silent: no progress bar polluting stdout
    ]
    if extensions:
        ext_str = ",".join(f".{e.lstrip('.')}" for e in extensions)
        parts.extend(["-e", shlex.quote(ext_str)])
    # Read the JSON file after the run completes — ffuf's JSON output is
    # only valid when -o is used.
    return " ".join(parts) + " ; cat /tmp/ffuf-out.json 2>/dev/null"

def _parse_ffuf_output(output: str) -> dict[str, Any]:
    """Parse ffuf's JSON results dump from stdout (we cat the -o file)."""
    # Find the JSON object — it's on its own line(s) after the ffuf banner.
    start = output.find("{")
    if start == -1:
        return {"hits": [], "total_requests": 0, "raw_excerpt": output[:500]}
    try:
        data = json.loads(output[start:])
    except json.JSONDecodeError:
        return {"hits": [], "total_requests": 0, "raw_excerpt": output[:500]}
    hits = []
    for r in data.get("results", []):
        hits.append({
            "path": r.get("input", {}).get("FUZZ", "?"),
            "url": r.get("url", "?"),
            "status": r.get("status", 0),
            "size": r.get("length", 0),
        })
    return {
        "hits": hits,
        "total_requests": data.get("commandline", "").count("FUZZ") and len(hits),
    }


# --- hydra_brute ---------------------------------------------------------

def _build_hydra_cmd(
    *,
    target: str,
    service: str,
    userlist: str,
    passlist: str,
    max_attempts: int,
    form_path: str | None,
) -> str:
    """Construct a hydra command line with anti-lockout flags.

    -t 1 forces single-threaded execution (no concurrent attempts that
    could trip rate limiters). The -L/-l choice depends on whether the
    arg looks like a path (starts with /) or an inline list (we wrap
    in printf | grep).
    """
    parts = ["hydra", "-t", "1"]
    parts.extend(_hydra_user_arg(userlist))
    parts.extend(_hydra_pass_arg(passlist))
    # -f stops at first success — anti-lockout on top of -t 1.
    parts.append("-f")
    parts.append(shlex.quote(target))
    if service == "http-post-form" and form_path:
        parts.append("http-post-form")
        parts.append(shlex.quote(form_path))
    else:
        parts.append(shlex.quote(service))
    base = " ".join(parts)
    # Cap total attempts via timeout fallback at ~5s per attempt; hydra
    # has no native "stop after N attempts" flag.
    timeout_s = max(10, max_attempts * 5)
    return f"timeout {timeout_s} {base}"

def _hydra_user_arg(userlist: str) -> list[str]:
    if userlist.startswith("/"):
        return ["-L", shlex.quote(userlist)]
    # Inline list: comma-separated, single -l for single user, -L via /tmp file otherwise
    if "," not in userlist:
        return ["-l", shlex.quote(userlist)]
    # Multiple inline users — write to /tmp via printf in the cmd.
    return ["-L", _inline_list_path(userlist, "users")]

def _hydra_pass_arg(passlist: str) -> list[str]:
    if passlist.startswith("/"):
        return ["-P", shlex.quote(passlist)]
    if "," not in passlist:
        return ["-p", shlex.quote(passlist)]
    return ["-P", _inline_list_path(passlist, "passes")]

def _inline_list_path(items: str, kind: str) -> str:
    """For now, just emit a /tmp path — the agent must pre-populate it
    with `execute("printf '...' > /tmp/...")` if it wants to use inline
    lists. A future iteration could embed the printf in the hydra cmd.
    """
    return f"/tmp/hellhound-{kind}.txt"

def _parse_hydra_output(output: str) -> dict[str, Any]:
    """Extract creds from hydra's `[port][service] login: X password: Y` lines."""
    pattern = re.compile(
        r"\[(\d+)\]\[([^\]]+)\]\s+host:\s+(\S+)\s+login:\s+(\S+)\s+password:\s+(\S+)"
    )
    found: list[dict[str, Any]] = []
    for m in pattern.finditer(output):
        found.append({
            "port": int(m.group(1)),
            "service": m.group(2),
            "host": m.group(3),
            "user": m.group(4),
            "pass": m.group(5),
        })
    return {
        "credentials_found": found,
        "raw_excerpt": _truncate_execute_output(output),
    }


# --- cve_lookup ---------------------------------------------------------
