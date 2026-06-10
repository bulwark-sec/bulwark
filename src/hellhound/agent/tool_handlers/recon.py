"""recon tool handlers."""
import json
from collections.abc import Callable
from typing import Any

from hellhound.agent.playbooks import get_playbook
from hellhound.agent.tool_helpers import (
    _cve_result_to_dict,
    _truncate_execute_output,
)
from hellhound.audit import AuditLog
from hellhound.data.cve_catalog import lookup as cve_lookup_fn
from hellhound.guards import ScopeGuard
from hellhound.sandbox import Sandbox
from hellhound.stealth import get_profile, resolve_command
from hellhound.vault import Vault


def _handle_cve_lookup(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    cve_result = cve_lookup_fn(args["component"], args["version"])
    content = json.dumps(_cve_result_to_dict(cve_result), indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "component": args["component"],
            "version": args["version"],
            "match_count": len(cve_result.matches),
            "component_known": cve_result.component_known,
        })
    return content, False

def _handle_run_playbook(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    try:
        playbook = get_playbook(args["name"])
    except KeyError as exc:
        return f"ERROR: {exc}", True
    content = playbook.render(args["target"])
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "playbook": args["name"], "target": args["target"],
            "step_count": len(playbook.steps),
        })
    return content, False

def _handle_recon(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'recon' requires sandbox and scope_guard")
    profile = get_profile(scope_guard.stealth_profile)
    cmd = resolve_command(profile, args["intent"], args["target"])
    scope_guard.check(cmd)
    result = sandbox.execute(cmd, timeout=300)
    output = _truncate_execute_output(result.stdout)
    content = (
        f"profile={profile.name} cmd={cmd}\n"
        f"exit_code={result.exit_code} truncated={result.truncated}\n"
        f"---STDOUT---\n{output}"
    )
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "intent": args["intent"], "target": args["target"],
            "profile": profile.name,
            "exit_code": result.exit_code,
        })
    return content, result.exit_code != 0


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "cve_lookup": _handle_cve_lookup,
    "run_playbook": _handle_run_playbook,
    "recon": _handle_recon,
}
