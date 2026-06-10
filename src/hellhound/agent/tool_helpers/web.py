"""tool_helpers · web helpers (split out of the 1139-line module)."""
import json
import secrets
import shlex
from typing import Any

from hellhound.guards import ScopeGuard
from hellhound.sandbox import Sandbox

_HTTP_BODY_PREVIEW_CAP = 3000

# execute() output cap. The sandbox already truncates at ~50KB; this is a
# secondary, tighter cap for the LLM context. nmap -A or a directory
# bust can otherwise burn 50K tokens for content the LLM rarely needs in
# full. Strategy: keep the head AND the tail, drop the middle. Pentesting
# output is often "summary at top, details at bottom"; either end is more
# valuable than the middle.

_EXECUTE_HEAD_CAP = 3000

_EXECUTE_TAIL_CAP = 3000

# Sandbox-side path for the session cookie jar. /tmp is always writable
# regardless of the user inside the container; sandbox.stop() drops the
# whole container so the jar doesn't outlive the engagement.

_SESSION_COOKIE_JAR = "/tmp/hellhound-session.cookies"

# Default wordlist for dir_brute. We bundle a focused ~150-entry list at
# project install time and `build_engagement` uploads it into the sandbox
# via `Sandbox.upload_text` (the Kali image has no curated wordlists by
# default). Operator can pass `wordlist_path` to override and point at
# /usr/share/wordlists/... if they've extended the sandbox image.

_HTTP_TIMING_MARKER = "---BULWARK-TIMING---"

def _http_request(
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None,
    timeout_seconds: int,
    sandbox: Sandbox,
    scope_guard: ScopeGuard,
    use_session: bool = False,
    write_session: bool = False,
    follow_redirects: bool = False,
) -> dict[str, Any]:
    """Run an HTTP request via curl in the sandbox; return structured response.

    Goes through ScopeGuard like every other network operation — the URL's
    host is checked before curl is invoked. -k accepts self-signed certs
    (common for internal targets); -i emits headers + body; the response
    timing is appended via -w with a sentinel marker we split on.

    Cookie behaviour:
    - ``use_session=True`` adds ``--cookie <jar>`` so previously stored
      cookies are sent with the request. Sessions in real apps often
      rotate the cookie on subsequent requests — when use_session is
      set we ALSO write the jar back so any Set-Cookie in the response
      replaces the stored value. ``login`` is the only caller that
      writes the jar without reading it (the original write).
    - ``write_session=True`` (set explicitly by ``login``) adds
      ``--cookie-jar`` so the response Set-Cookie headers are persisted
      even when use_session is False (e.g. first login).
    - ``follow_redirects=True`` adds ``--location`` so 30x responses are
      followed up to curl's default max-redirs (50). The returned
      response represents the FINAL hop. Off by default — many tests
      need to inspect the 30x itself.
    """
    method_up = method.upper()
    parts: list[str] = [
        "curl",
        "-s",
        "-i",
        "-k",
        "-m", str(timeout_seconds),
        "-X", method_up,
        "-w", f"\\n{_HTTP_TIMING_MARKER}\\n%{{time_total}}",
    ]
    if use_session:
        parts.extend(["--cookie", _SESSION_COOKIE_JAR])
        # Write back too, so cookies the server rotates mid-session
        # don't get stale — common pattern in modern frameworks.
        parts.extend(["--cookie-jar", _SESSION_COOKIE_JAR])
    elif write_session:
        parts.extend(["--cookie-jar", _SESSION_COOKIE_JAR])
    if follow_redirects:
        parts.append("--location")
    for k, v in headers.items():
        parts.extend(["-H", shlex.quote(f"{k}: {v}")])
    if body is not None and method_up in ("POST", "PUT", "PATCH"):
        parts.extend(["--data-binary", shlex.quote(body)])
    parts.append(shlex.quote(url))
    cmd = " ".join(parts)

    scope_guard.check(cmd)
    result = sandbox.execute(cmd, timeout=timeout_seconds + 5)

    raw = result.stdout
    elapsed_ms: int | None = None
    if _HTTP_TIMING_MARKER in raw:
        raw, timing_str = raw.rsplit(_HTTP_TIMING_MARKER, 1)
        try:
            elapsed_ms = int(float(timing_str.strip()) * 1000)
        except ValueError:
            elapsed_ms = None
        # Trim the trailing newline curl writes before the marker.
        raw = raw.rstrip("\r\n")

    # Split headers from body at the first blank line.
    head_part, body_part = _split_headers_body(raw)
    status_code, parsed_headers = _parse_response_headers(head_part)

    body_total = len(body_part)
    body_preview = body_part[:_HTTP_BODY_PREVIEW_CAP]
    body_truncated = body_total > _HTTP_BODY_PREVIEW_CAP

    return {
        "status": status_code,
        "headers": parsed_headers,
        "body_preview": body_preview,
        "body_truncated": body_truncated,
        "body_total_bytes": body_total,
        "elapsed_ms": elapsed_ms,
        "exit_code": result.exit_code,
    }


# --- browser (Playwright sidecar) ----------------------------------------

# Where the Node controller + its node_modules live inside the Kali image.
# Matches the path the Dockerfile installs to.

_BROWSER_CONTROLLER_PATH = "/opt/bulwark-browser/controller.js"
# Per-call command file the controller reads from stdin.

_BROWSER_CMD_DIR = "/tmp/hellhound/browser"
# Max bytes of stdout to surface to the LLM (the controller already caps
# its own HTML / log payloads, so this is a defensive secondary cap).

_BROWSER_OUTPUT_CAP = 64 * 1024
# Ops the controller exposes; mirrored here to fail-fast before exec.

_BROWSER_OPS: frozenset[str] = frozenset({
    "navigate", "screenshot", "evaluate",
    "intercept_xhr", "fill_login", "dom_xss_probe",
})

def _dispatch_browser(
    args: dict[str, Any], *, sandbox: Sandbox, scope_guard: ScopeGuard,
) -> tuple[str, bool]:
    """Wrap the Node Playwright controller. Returns (content, is_error).

    Builds a JSON command, uploads it via sandbox.upload_text(), then
    executes `node controller.js < /tmp/.../<cmd-file>`. Every URL is
    scope-checked via the existing ScopeGuard.check() pipe (we synthesise
    a `curl <url>` to reuse the existing target-extraction logic) before
    the browser is spawned.
    """
    op = str(args.get("op", "")).strip()
    url = str(args.get("url", "")).strip()
    if op not in _BROWSER_OPS:
        return f"browser: unknown op {op!r}; expected one of {sorted(_BROWSER_OPS)}", True
    if not url:
        return "browser: url required", True

    # Scope check — synthesise a curl invocation against the URL so the
    # existing target-extraction logic handles it (same pattern used by
    # http()). Raises ScopeViolation on out-of-scope / blacklisted hosts.
    scope_guard.check(f"curl {url}")

    # Per-op required-args validation. Failing here saves a sandbox round-trip.
    if op == "evaluate" and not args.get("script"):
        return "browser.evaluate: script required", True
    if op == "intercept_xhr" and not args.get("pattern"):
        return "browser.intercept_xhr: pattern required", True
    if op == "fill_login":
        for k in ("selector_user", "selector_pass", "username", "password"):
            if k not in args or args.get(k) is None:
                return f"browser.fill_login: {k} required", True
    if op == "dom_xss_probe":
        for k in ("param", "payload"):
            if k not in args or args.get(k) is None:
                return f"browser.dom_xss_probe: {k} required", True

    # Build the command JSON — pass everything the controller might need.
    # The controller ignores fields it doesn't use per op.
    cmd: dict[str, Any] = {
        "op": op,
        "url": url,
    }
    for key in (
        "session", "wait_until", "timeout_ms", "full_page",
        "script", "pattern",
        "selector_user", "selector_pass", "username", "password",
        "submit_selector", "param", "payload",
    ):
        if key in args and args[key] is not None:
            cmd[key] = args[key]
    cmd_json = json.dumps(cmd)

    # Materialise the command in the sandbox + launch.
    token = secrets.token_hex(4)
    cmd_path = f"{_BROWSER_CMD_DIR}/cmd-{token}.json"
    sandbox.upload_text(cmd_path, cmd_json)

    # The Node controller defaults to a 15s per-op timeout; give the
    # exec wrapper a +10s grace window so we let the controller emit
    # its own error JSON instead of getting SIGTERM'd by `timeout`.
    inner_timeout_ms = int(args.get("timeout_ms") or 15000)
    exec_timeout = max(20, (inner_timeout_ms // 1000) + 10)
    exec_cmd = (
        f"node {shlex.quote(_BROWSER_CONTROLLER_PATH)} "
        f"< {shlex.quote(cmd_path)}"
    )
    result = sandbox.execute(exec_cmd, timeout=exec_timeout)

    stdout = (result.stdout or "").strip()
    # The controller's last line is the JSON response. Earlier lines may
    # be Chromium/Playwright debug spam — take the last non-blank line.
    last_line = ""
    for line in reversed(stdout.splitlines()):
        if line.strip():
            last_line = line.strip()
            break
    if not last_line:
        return (
            f"browser: empty output from controller (exit_code="
            f"{result.exit_code}). Is Node + Playwright installed in the "
            f"sandbox? See docker/browser/."
        ), True

    # Cap the response surface for LLM context safety. We keep the raw
    # JSON (callers might want to parse it) but truncate via the cap.
    if len(last_line) > _BROWSER_OUTPUT_CAP:
        head = last_line[: _BROWSER_OUTPUT_CAP // 2]
        tail = last_line[-_BROWSER_OUTPUT_CAP // 2 :]
        last_line = (
            f"{head}\n... <truncated {len(last_line) - _BROWSER_OUTPUT_CAP} bytes>\n{tail}"
        )

    # Treat non-zero exit OR ok:false JSON as an error.
    is_error = result.exit_code != 0
    if not is_error:
        try:
            payload = json.loads(last_line)
            is_error = not bool(payload.get("ok", True))
        except json.JSONDecodeError:
            # Controller speaks JSON exclusively; non-JSON output is a bug.
            is_error = True
    return last_line, is_error

def _truncate_execute_output(output: str) -> str:
    """Cap shell stdout at head+tail. Drop the middle with a marker.

    The sandbox already enforces a hard 50KB cap; this is a SECONDARY,
    tighter cap so the LLM context doesn't fill with verbose output it
    rarely needs in full. Keeping head AND tail (vs head only) preserves
    both the "summary line" pentesting tools print first and the "exit
    status line" they print last.
    """
    if len(output) <= _EXECUTE_HEAD_CAP + _EXECUTE_TAIL_CAP:
        return output
    head = output[:_EXECUTE_HEAD_CAP]
    tail = output[-_EXECUTE_TAIL_CAP:]
    dropped = len(output) - _EXECUTE_HEAD_CAP - _EXECUTE_TAIL_CAP
    return (
        f"{head}\n"
        f"\n…[{dropped:,} bytes truncated]…\n\n"
        f"{tail}"
    )

def _compare_responses(
    url: str,
    authed: dict[str, Any],
    unauthed: dict[str, Any],
) -> dict[str, Any]:
    """Diff two _http_request responses for auth_state_compare.

    The summary is what the agent reasons about: did auth and unauth
    actually differ? If not, the endpoint is leaking — IDOR/broken
    access control finding to write up.
    """
    auth_status = authed.get("status")
    unauth_status = unauthed.get("status")
    auth_size = authed.get("body_total_bytes", 0)
    unauth_size = unauthed.get("body_total_bytes", 0)
    return {
        "url": url,
        "auth": {
            "status": auth_status,
            "body_bytes": auth_size,
            "elapsed_ms": authed.get("elapsed_ms"),
        },
        "unauth": {
            "status": unauth_status,
            "body_bytes": unauth_size,
            "elapsed_ms": unauthed.get("elapsed_ms"),
        },
        "differs_status": auth_status != unauth_status,
        "differs_body_size_bytes": abs(auth_size - unauth_size),
        "verdict": _auth_compare_verdict(
            auth_status, unauth_status, auth_size, unauth_size
        ),
    }

def _auth_compare_verdict(
    auth_status: int | None,
    unauth_status: int | None,
    auth_size: int,
    unauth_size: int,
) -> str:
    """Heuristic verdict to nudge the LLM.

    Three patterns matter:
    - Both 2xx with similar body → endpoint leaks data without auth.
    - Auth 2xx, unauth 4xx/3xx → behaves correctly: protected.
    - Both 4xx/5xx → endpoint may not exist or be broken; not actionable.
    """
    if auth_status is None or unauth_status is None:
        return "inconclusive: one or both requests failed"
    auth_ok = 200 <= auth_status < 300
    unauth_ok = 200 <= unauth_status < 300
    if auth_ok and unauth_ok and abs(auth_size - unauth_size) < 64:
        return "leaks: unauthenticated access returns similar content (likely broken access control)"
    if auth_ok and not unauth_ok:
        return "protected: unauth correctly rejected"
    if not auth_ok and not unauth_ok:
        return "inconclusive: neither auth nor unauth got a 2xx"
    if auth_ok and unauth_ok:
        return "differs: both 2xx but body sizes diverge — inspect bodies"
    return "atypical: see status codes"

def _split_headers_body(raw: str) -> tuple[str, str]:
    """Split a curl -i response at the first blank line.

    HTTP can use \\r\\n\\r\\n (RFC) or just \\n\\n (lenient servers); curl
    typically passes through whatever the server sent. Falls back to the
    whole text as headers when no blank line is found (e.g. connection
    refused, malformed).
    """
    for sep in ("\r\n\r\n", "\n\n"):
        if sep in raw:
            head, body = raw.split(sep, 1)
            return head, body
    return raw, ""

def _parse_response_headers(head: str) -> tuple[int | None, dict[str, str]]:
    """Parse "HTTP/1.1 200 OK\\nServer: foo\\n..." into (status, headers).

    Tolerates malformed input: returns (None, {}) on no status line.
    Header names preserved as-given (operator may want to see exact case).
    """
    if not head.strip():
        return None, {}
    lines = [ln for ln in head.split("\n") if ln.strip()]
    status_code: int | None = None
    if lines:
        first = lines[0].strip()
        # Format: "HTTP/<ver> <status> <reason>"
        bits = first.split()
        if len(bits) >= 2:
            try:
                status_code = int(bits[1])
            except ValueError:
                status_code = None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
    return status_code, headers


# --- sqlmap_run ----------------------------------------------------------
