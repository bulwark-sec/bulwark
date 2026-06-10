"""StepContext — the bag of dependencies an engine-step uses to do work.

A step receives a StepContext, performs its cascade, optionally writes
to ctx.vault, and returns a StepResult. ctx.http() and ctx.exec() are
the canonical I/O entry points: they go through scope_guard + audit
log, so step authors don't have to remember to log or check scope
themselves.
"""
import shlex
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol

if TYPE_CHECKING:
    from hellhound.guards import ScopeGuard
    from hellhound.sandbox import ExecResult, Sandbox
    from hellhound.vault import Vault


class AuditSink(Protocol):
    """Anything that records audit events — the real AuditLog or the no-op sink
    used when dispatch runs without one. Lets StepContext accept both without a
    cast."""

    def append(self, event: dict[str, Any]) -> None: ...


@dataclass
class StepContext:
    """Dependencies bundle handed to every engine-step call."""

    sandbox: "Sandbox"
    vault: "Vault"
    scope: "ScopeGuard"
    audit: AuditSink
    args: dict[str, Any] = field(default_factory=dict)
    timeout_s: int = 60

    def http(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: str | None = None,
        timeout: int = 10,
    ) -> "ExecResult":
        """HTTP request executed inside the sandbox via curl.

        Goes through scope_guard.check() first, then audit-logs the
        request. Returns the sandbox ExecResult so step authors see
        the same response shape as ctx.exec().
        """
        cmd_parts = [
            "curl", "-sS", "-i",
            "--max-time", str(timeout),
            "-X", method.upper(),
        ]
        if headers:
            for k, v in headers.items():
                cmd_parts.extend(["-H", f"{k}: {v}"])
        if data is not None:
            cmd_parts.extend(["--data-binary", data])
        cmd_parts.append(url)
        cmd = " ".join(shlex.quote(p) for p in cmd_parts)

        self.scope.check(cmd)
        result = self.sandbox.execute(cmd, timeout=timeout + 5)
        self.audit.append({
            "event": "engine_step.http",
            "method": method.upper(),
            "url": url,
            "exit_code": result.exit_code,
            "stdout_len": len(result.stdout or ""),
        })
        return result

    def exec(self, cmd: str, *, timeout: int | None = None) -> "ExecResult":
        """Run an arbitrary command in the sandbox. Scope-checked + audited."""
        self.scope.check(cmd)
        result = self.sandbox.execute(cmd, timeout=timeout)
        self.audit.append({
            "event": "engine_step.exec",
            "cmd": cmd,
            "exit_code": result.exit_code,
            "stdout_len": len(result.stdout or ""),
        })
        return result
