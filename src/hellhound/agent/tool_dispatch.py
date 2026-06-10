"""Tool dispatch — registry of per-tool handlers + the router.

Each _handle_<tool> owns one tool's logic; _HANDLERS maps name → handler;
dispatch_tool() is the thin router (look up handler, fall through to the
engine-step registry, single ScopeViolation/Exception envelope). Split out
of agent/tools.py so that file is a pure back-compat facade. (5.4)
"""
import json
from collections.abc import Callable
from typing import Any

import hellhound.agent.engine_steps as _engine_steps_mod
from hellhound.agent.engine_steps._context import AuditSink
from hellhound.agent.engine_steps._context import StepContext as _StepCtx
from hellhound.agent.tool_handlers import (
    brute,
    exploit,
    graph,
    postex,
    recon,
    vault,
    web,
)
from hellhound.agent.tool_helpers import (
    _NullAudit,
)

# Re-exported for backward-compat: callers and ~37 tests import these from
# hellhound.agent.tools. The redundant `as` aliases mark them as intentional
# re-exports (the schemas now live in agent.tool_schemas).
from hellhound.agent.tool_schemas import TOOL_SCHEMAS as TOOL_SCHEMAS
from hellhound.agent.tool_schemas import tool_schemas as tool_schemas
from hellhound.audit import AuditLog
from hellhound.guards import ScopeGuard, ScopeViolation
from hellhound.sandbox import Sandbox
from hellhound.vault import Vault

_HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    **vault.HANDLERS,
    **recon.HANDLERS,
    **exploit.HANDLERS,
    **web.HANDLERS,
    **brute.HANDLERS,
    **postex.HANDLERS,
    **graph.HANDLERS,
}


def dispatch_tool(
    name: str,
    args: dict[str, Any],
    *,
    vault: Vault | None,
    sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None,
    audit: AuditLog | None,
) -> tuple[str, bool]:
    """Execute a tool call from the LLM. Returns (content, is_error).

    Always logs `tool.call` to audit on entry. Logs the matching outcome
    (`tool.result` / `tool.error` / `scope.violation`) on exit. Never raises;
    all errors are converted to (error_string, True) so the agent loop can
    feed the error back to the LLM.
    """
    if audit is not None:
        audit.append({"event": "tool.call", "name": name, "args": args})

    try:
        handler = _HANDLERS.get(name)
        if handler is not None:
            return handler(
                name, args, vault=vault, sandbox=sandbox,
                scope_guard=scope_guard, audit=audit,
            )

        # Engine-step dispatch — registered cascades that run in code.
        if name in _engine_steps_mod._REGISTRY:
            entry = _engine_steps_mod._REGISTRY[name]
            # Guard the deps at the boundary so a None can't be cast into the
            # cascade and crash deep inside it — fail cleanly here instead.
            if sandbox is None or vault is None or scope_guard is None:
                raise RuntimeError(
                    f"engine-step '{name}' requires sandbox, vault and scope_guard"
                )
            _audit: AuditSink = audit if audit is not None else _NullAudit()
            _audit.append({
                "event": "engine_step.start",
                "name": name,
                "args": args,
                "default_timeout_s": entry.default_timeout_s,
            })
            ctx = _StepCtx(
                sandbox=sandbox,
                vault=vault,
                scope=scope_guard,
                audit=_audit,
                args=args,
                timeout_s=entry.default_timeout_s,
            )
            try:
                step_result = entry.fn(ctx)
            except Exception as exc:
                _audit.append({
                    "event": "engine_step.result",
                    "name": name,
                    "passed": False,
                    "error": str(exc),
                })
                return f"engine_step '{name}' crashed: {exc}", True

            _audit.append({
                "event": "engine_step.result",
                "name": name,
                "passed": step_result.passed,
                "finding_id": step_result.finding_id,
            })
            return json.dumps(step_result.to_dict()), False

        raise KeyError(f"unknown tool: {name}")

    except ScopeViolation as e:
        if audit is not None:
            audit.append({"event": "scope.violation", "tool": name, "reason": str(e)})
        return f"SCOPE VIOLATION: {e}", True
    except Exception as e:
        if audit is not None:
            audit.append({"event": "tool.error", "tool": name, "error": str(e)})
        return f"ERROR: {type(e).__name__}: {e}", True
