"""web tool handlers."""
import json
from collections.abc import Callable
from typing import Any

from hellhound.agent.tool_helpers import (
    _SESSION_COOKIE_JAR,
    _capture_hints_for,
    _compare_responses,
    _dispatch_browser,
    _http_request,
)
from hellhound.audit import AuditLog
from hellhound.guards import ScopeGuard
from hellhound.sandbox import Sandbox
from hellhound.vault import Vault


def _handle_http(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'http' requires sandbox and scope_guard")
    response = _http_request(
        method=args.get("method", "GET"),
        url=args["url"],
        headers=args.get("headers") or {},
        body=args.get("body"),
        timeout_seconds=int(args.get("timeout_seconds", 10)),
        sandbox=sandbox,
        scope_guard=scope_guard,
        use_session=bool(args.get("use_session", False)),
        follow_redirects=bool(args.get("follow_redirects", False)),
    )
    content = json.dumps(response, indent=2)
    content += _capture_hints_for(content, sandbox)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "status": response.get("status"),
            "url": args["url"],
        })
    # Mark as error when curl itself failed (network unreachable, DNS,
    # timeout, TLS handshake) — distinct from a 4xx/5xx response,
    # which is a normal HTTP outcome the agent should reason about.
    is_error = response.get("status") is None
    return content, is_error

def _handle_browser(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'browser' requires sandbox and scope_guard")
    content, is_error = _dispatch_browser(
        args, sandbox=sandbox, scope_guard=scope_guard,
    )
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "op": args.get("op"), "url": args.get("url"),
            "is_error": is_error,
        })
    return content, is_error

def _handle_login(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'login' requires sandbox and scope_guard")
    response = _http_request(
        method=args.get("method", "POST"),
        url=args["url"],
        headers=args.get("headers") or {},
        body=args.get("body"),
        timeout_seconds=int(args.get("timeout_seconds", 10)),
        sandbox=sandbox,
        scope_guard=scope_guard,
        write_session=True,
    )
    content = json.dumps(response, indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "status": response.get("status"),
            "url": args["url"],
        })
    # The agent should reason about a 2xx vs 4xx login response;
    # only a network-level failure is an "error" from the tool's
    # point of view.
    return content, response.get("status") is None

def _handle_logout(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None:
        raise RuntimeError("'logout' requires sandbox")
    sandbox.execute(f"rm -f {_SESSION_COOKIE_JAR}", timeout=5)
    if audit is not None:
        audit.append({"event": "tool.result", "name": name})
    return "session cookie jar cleared", False

def _handle_auth_state_compare(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError(
            "'auth_state_compare' requires sandbox and scope_guard"
        )
    url = args["url"]
    method = args.get("method", "GET")
    authed = _http_request(
        method=method, url=url, headers={}, body=None,
        timeout_seconds=10,
        sandbox=sandbox, scope_guard=scope_guard,
        use_session=True,
    )
    unauthed = _http_request(
        method=method, url=url, headers={}, body=None,
        timeout_seconds=10,
        sandbox=sandbox, scope_guard=scope_guard,
        use_session=False,
    )
    comparison = _compare_responses(url, authed, unauthed)
    content = json.dumps(comparison, indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "url": url,
            "differs_status": comparison["differs_status"],
        })
    # Both requests have to succeed at the network level for the
    # comparison to be meaningful.
    is_error = (
        authed.get("status") is None or unauthed.get("status") is None
    )
    return content, is_error


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "http": _handle_http,
    "browser": _handle_browser,
    "login": _handle_login,
    "logout": _handle_logout,
    "auth_state_compare": _handle_auth_state_compare,
}
