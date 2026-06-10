"""postex tool handlers."""
import json
import secrets
from collections.abc import Callable
from typing import Any

import hellhound.agent.tool_helpers as _th
from hellhound.agent.tool_helpers import (
    _requires_profile_min,
)
from hellhound.audit import AuditLog
from hellhound.guards import ScopeGuard
from hellhound.lessons import find_similar as _find_similar_lessons
from hellhound.postex.pivot import Pivot as _Pivot_lib
from hellhound.postex.reverse_listener import ReverseListener as _ReverseListener_lib
from hellhound.postex.shell_session import RelayShellSession as _RelayShellSession_lib
from hellhound.postex.shell_session import ShellSession as _ShellSession_lib
from hellhound.sandbox import Sandbox
from hellhound.vault import Vault


def _handle_target_shell(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    action = args.get("action", "")
    if action == "spawn":
        # Heavy: spawn_via != 'exec' (i.e. listener or ssh) requires ≥normal.
        spawn_via = args.get("spawn_via", "exec")
        current_profile = scope_guard.stealth_profile if scope_guard is not None else "loud"
        if spawn_via != "exec" and not _requires_profile_min(
            "normal", current_profile,
        ):
            return (
                f"tool_blocked_by_profile: target_shell spawn_via='{spawn_via}' "
                f"requires stealth_profile >= normal, current = {current_profile}",
                True,
            )
        # Listener handoff: spawn_via is a registered listener_id ⇒
        # bridge to the captured reverse shell instead of pexpect-
        # spawning a new local process. The session_id matches the
        # listener_id so subsequent run/close calls Just Work.
        if (
            sandbox is not None
            and spawn_via in sandbox._listeners
        ):
            listener = sandbox._listeners[spawn_via]
            try:
                relay = _RelayShellSession_lib.attach(listener=listener)
            except Exception as exc:
                return f"target_shell spawn failed: {exc}", True
            sandbox._sessions[relay.session_id] = relay
            if audit is not None:
                audit.append({
                    "event": "tool.result", "name": name,
                    "action": "spawn", "session_id": relay.session_id,
                    "via": spawn_via,
                })
            return json.dumps(
                {"session_id": relay.session_id, "cwd": relay.cwd}
            ), False
        cmd = args.get("cmd", "bash")
        session_id = f"s-{secrets.token_hex(4)}"
        try:
            sess = _ShellSession_lib.spawn(cmd=cmd, session_id=session_id)
        except Exception as exc:
            return f"target_shell spawn failed: {exc}", True
        if sandbox is not None:
            sandbox._sessions[session_id] = sess
        if audit is not None:
            audit.append({"event": "tool.result", "name": name, "action": "spawn", "session_id": session_id})
        return json.dumps({"session_id": session_id, "cwd": sess.cwd}), False

    if action == "run":
        sid = args.get("session_id", "")
        if sandbox is None or sid not in sandbox._sessions:
            return f"unknown session '{sid}'", True
        active_sess = sandbox._sessions[sid]
        cmd = args["cmd"]
        timeout = int(args.get("timeout_seconds", 30))
        try:
            output = active_sess.run(cmd, timeout=timeout)
        except Exception as exc:
            return f"target_shell run failed: {exc}", True
        return json.dumps(
            {"session_id": sid, "output": output, "cwd": active_sess.cwd}
        ), False

    if action == "close":
        sid = args.get("session_id", "")
        if sandbox is None or sid not in sandbox._sessions:
            return f"unknown session '{sid}'", True
        sandbox._sessions[sid].close()
        del sandbox._sessions[sid]
        return json.dumps({"closed": sid}), False

    if action == "list":
        if sandbox is None:
            return json.dumps({"sessions": []}), False
        sessions = [
            {"session_id": s.session_id, "cwd": s.cwd, "spawn_cmd": s.spawn_cmd}
            for s in sandbox._sessions.values()
        ]
        return json.dumps({"sessions": sessions}), False

    return f"target_shell: unknown action '{action}'", True

def _handle_reverse_listener(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if scope_guard is not None and not _requires_profile_min(
        "normal", scope_guard.stealth_profile,
    ):
        return (
            f"tool_blocked_by_profile: reverse_listener requires "
            f"stealth_profile >= normal, current = {scope_guard.stealth_profile}",
            True,
        )
    action = args.get("action", "")
    if action == "start":
        if sandbox is None:
            return "reverse_listener start requires a sandbox", True
        lid = f"L-{secrets.token_hex(3)}"
        try:
            lst = _ReverseListener_lib.start(
                sandbox=sandbox, listener_id=lid, port=args.get("port"),
            )
        except Exception as exc:
            return f"reverse_listener start failed: {exc}", True
        return json.dumps({"listener_id": lid, "port": lst.port}), False

    if action == "poll":
        lid = args.get("listener_id", "")
        if sandbox is None or lid not in sandbox._listeners:
            return f"unknown listener '{lid}'", True
        output = sandbox._listeners[lid].poll()
        return json.dumps({"listener_id": lid, "output": output}), False

    if action == "stop":
        lid = args.get("listener_id", "")
        if sandbox is None or lid not in sandbox._listeners:
            return f"unknown listener '{lid}'", True
        sandbox._listeners[lid].stop()
        return json.dumps({"stopped": lid}), False

    if action == "list":
        if sandbox is None:
            return json.dumps({"listeners": []}), False
        return json.dumps({
            "listeners": [
                {"listener_id": lst.listener_id, "port": lst.port}
                for lst in sandbox._listeners.values()
            ],
        }), False

    return f"reverse_listener: unknown action '{action}'", True

def _handle_pivot(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if scope_guard is not None and not _requires_profile_min(
        "normal", scope_guard.stealth_profile,
    ):
        return (
            f"tool_blocked_by_profile: pivot requires "
            f"stealth_profile >= normal, current = {scope_guard.stealth_profile}",
            True,
        )
    if sandbox is None or scope_guard is None:
        return "pivot requires sandbox and scope_guard", True
    action = args.get("action", "")
    if action == "start":
        try:
            pivot = _Pivot_lib.start(
                sandbox=sandbox,
                pivot_id=args.get("pivot_id") or f"P-{secrets.token_hex(3)}",
                via_session=args["via_session"],
                target_cidr=args["target_cidr"],
                mode=args.get("mode", "ssh-dynamic"),
                scope=scope_guard.scope,
            )
        except ValueError as exc:
            return str(exc), True
        except Exception as exc:
            return f"pivot start failed: {exc}", True
        return json.dumps({
            "pivot_id": pivot.pivot_id,
            "socks_port": pivot.socks_port,
        }), False

    if action == "stop":
        pid = args.get("pivot_id", "")
        pivots = sandbox._pivots
        if pid not in pivots:
            return f"unknown pivot '{pid}'", True
        pivots[pid].stop()
        return json.dumps({"stopped": pid}), False

    if action == "list":
        pivots = sandbox._pivots
        return json.dumps({
            "pivots": [
                {"pivot_id": p.pivot_id, "socks_port": p.socks_port,
                 "target_cidr": p.target_cidr, "via_session": p.via_session}
                for p in pivots.values()
            ],
        }), False

    return f"pivot: unknown action '{action}'", True

def _handle_recall_past_attacks(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    tech_stack = args.get("tech_stack")
    if not tech_stack or not isinstance(tech_stack, list):
        return "tech_stack (list[str]) required", True
    limit = max(1, min(int(args.get("limit", 3)), 10))
    matches = _find_similar_lessons(
        list(tech_stack), lessons_path=_th._lessons_path_for(), limit=limit,
    )
    recall_payload: dict[str, list[dict[str, Any]]] = {
        "matches": [
            {
                "lesson_id": lesson.id,
                "engagement": lesson.engagement,
                "signature": {
                    "tech_stack": list(lesson.signature.tech_stack),
                    "ports": list(lesson.signature.ports),
                    "outcome": lesson.signature.outcome,
                },
                "chain": lesson.chain,
                "key_steps": list(lesson.key_steps),
                "jaccard": round(score, 2),
            }
            for lesson, score in matches
        ],
    }
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "match_count": len(recall_payload["matches"]),
        })
    return json.dumps(recall_payload), False


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "target_shell": _handle_target_shell,
    "reverse_listener": _handle_reverse_listener,
    "pivot": _handle_pivot,
    "recall_past_attacks": _handle_recall_past_attacks,
}
