"""brute tool handlers."""
import json
from collections.abc import Callable
from typing import Any

from hellhound.agent.tool_helpers import (
    _DEFAULT_WORDLIST,
    _HYDRA_DEFAULT_MAX,
    _HYDRA_HARD_MAX,
    _build_dir_brute_cmd,
    _build_hydra_cmd,
    _build_sqlmap_cmd,
    _parse_ffuf_output,
    _parse_hydra_output,
    _parse_sqlmap_output,
    _requires_profile_min,
)
from hellhound.audit import AuditLog
from hellhound.guards import ScopeGuard
from hellhound.sandbox import Sandbox
from hellhound.vault import Vault


def _handle_sqlmap_run(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'sqlmap_run' requires sandbox and scope_guard")
    level = int(args.get("level", 1))
    risk = int(args.get("risk", 1))
    # Profile-aware ceiling: stealth/paranoid forbid escalation
    # past the safe defaults. Operator can still override by
    # switching profile to normal/loud for the engagement.
    if scope_guard.stealth_profile in ("stealth", "paranoid"):
        level = min(level, 1)
        risk = min(risk, 1)
    cmd = _build_sqlmap_cmd(
        url=args["url"],
        data=args.get("data"),
        cookie=args.get("cookie"),
        level=level,
        risk=risk,
    )
    scope_guard.check(cmd)
    result = sandbox.execute(cmd, timeout=600)
    parsed = _parse_sqlmap_output(result.stdout)
    content = json.dumps(parsed, indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "url": args["url"],
            "vulnerable": parsed.get("vulnerable", False),
        })
    return content, result.exit_code != 0

def _handle_dir_brute(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'dir_brute' requires sandbox and scope_guard")
    threads = int(args.get("threads", 10))
    # Profile-aware throttle: paranoid → 1 (sequential), stealth → ≤2.
    # Loud / normal keep the operator-supplied value (clamped 1-50
    # inside the builder).
    if scope_guard.stealth_profile == "paranoid":
        threads = 1
    elif scope_guard.stealth_profile == "stealth":
        threads = min(threads, 2)
    cmd = _build_dir_brute_cmd(
        target=args["target"],
        wordlist_path=args.get("wordlist_path", _DEFAULT_WORDLIST),
        extensions=args.get("extensions") or [],
        threads=threads,
    )
    scope_guard.check(cmd)
    result = sandbox.execute(cmd, timeout=600)
    parsed = _parse_ffuf_output(result.stdout)
    content = json.dumps(parsed, indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "target": args["target"],
            "hits": len(parsed.get("hits", [])),
        })
    return content, result.exit_code != 0 and not parsed.get("hits")

def _handle_hydra_brute(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'hydra_brute' requires sandbox and scope_guard")
    max_attempts = int(args.get("max_attempts", _HYDRA_DEFAULT_MAX))
    # Profile-aware tighter cap. Stealth/paranoid imply "do not
    # generate noisy auth attempts" — the operator should write
    # a candidate finding instead of brute-forcing.
    if not _requires_profile_min("normal", scope_guard.stealth_profile):
        profile_cap = 5
        if max_attempts > profile_cap:
            if audit is not None:
                audit.append({
                    "event": "tool.error", "tool": name,
                    "error": "max_attempts_exceeds_profile_cap",
                    "requested": max_attempts,
                    "profile": scope_guard.stealth_profile,
                    "cap": profile_cap,
                })
            return (
                f"max_attempts={max_attempts} exceeds the "
                f"{scope_guard.stealth_profile} profile cap "
                f"({profile_cap}). Write a candidate finding documenting "
                f"the brute plan, or switch profile.",
                True,
            )
    if max_attempts > _HYDRA_HARD_MAX:
        msg = (
            f"max_attempts={max_attempts} exceeds the hard cap "
            f"({_HYDRA_HARD_MAX}). Lower it; this cap exists to prevent "
            f"account lockout. Document the candidate finding instead "
            f"of grinding more credentials."
        )
        if audit is not None:
            audit.append({
                "event": "tool.error", "tool": name,
                "error": "max_attempts_exceeds_hard_cap",
                "requested": max_attempts,
            })
        return msg, True
    cmd = _build_hydra_cmd(
        target=args["target"],
        service=args["service"],
        userlist=args["userlist"],
        passlist=args["passlist"],
        max_attempts=max_attempts,
        form_path=args.get("form_path"),
    )
    scope_guard.check(cmd)
    result = sandbox.execute(cmd, timeout=300)
    parsed = _parse_hydra_output(result.stdout)
    content = json.dumps(parsed, indent=2)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "target": args["target"],
            "service": args["service"],
            "credentials_found": len(parsed.get("credentials_found", [])),
        })
    # Hydra exit codes: 0 = success (creds found), 1+ = no creds. Both
    # are valid outcomes; we don't mark them as errors.
    return content, False


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "sqlmap_run": _handle_sqlmap_run,
    "dir_brute": _handle_dir_brute,
    "hydra_brute": _handle_hydra_brute,
}
