"""Pivot — SOCKS5 forwarding through a target session for routing http()/exec.

Modes:
- ssh-dynamic: uses SSH -D <port> through an existing target_shell session.
- chisel: deferred to v3.7 (binary download + bidirectional tunnel setup).

Smart routing: pivot.smart_route(url) returns the SOCKS port if the URL's host
falls within pivot.target_cidr — http() consults this to auto-route through
the SOCKS proxy instead of going direct.
"""
import ipaddress
import re
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from hellhound.config import Scope
from hellhound.guards.scope import is_cidr_subset_of_scope

if TYPE_CHECKING:
    from hellhound.sandbox import Sandbox

_SOCKS_PORT_RANGE = range(1080, 1100)
_HOST_FROM_URL_RE = re.compile(r"^https?://([^/:]+)(?::\d+)?")


@dataclass
class Pivot:
    pivot_id: str
    via_session: str
    target_cidr: str
    socks_port: int
    sandbox: "Sandbox"
    _stopped: bool = field(default=False, repr=False)

    @classmethod
    def start(
        cls,
        *,
        sandbox: "Sandbox",
        pivot_id: str,
        via_session: str,
        target_cidr: str,
        mode: str,
        scope: Scope,
        socks_port: int | None = None,
    ) -> "Pivot":
        # SECURITY GATE: target_cidr must be a subset of the engagement scope.
        # This check MUST come first — before any side effects — so an LLM
        # jailbreak cannot pivot through a foothold to attack out-of-scope networks.
        if not is_cidr_subset_of_scope(target_cidr, scope):
            raise ValueError(
                f"pivot target_cidr '{target_cidr}' is out of scope "
                f"(scope.ips={scope.ips}, excluded={scope.excluded})"
            )
        if mode != "ssh-dynamic":
            raise ValueError(f"pivot mode '{mode}' not implemented (only ssh-dynamic for v3.6)")
        if via_session not in sandbox._sessions:
            raise ValueError(f"unknown via_session '{via_session}'")

        # Allocate a SOCKS port.
        if socks_port is None:
            existing: dict[str, Any] = getattr(sandbox, "_pivots", {})
            used = {p.socks_port for p in existing.values()}
            socks_port = next((p for p in _SOCKS_PORT_RANGE if p not in used), -1)
            if socks_port == -1:
                raise RuntimeError(f"SOCKS port range exhausted ({_SOCKS_PORT_RANGE})")

        ssh_cmd = (
            f"ssh -D 127.0.0.1:{socks_port} -fN -o StrictHostKeyChecking=no "
            f"localhost"
        )
        sandbox._sessions[via_session].run(ssh_cmd, timeout=30)

        pivot = cls(
            pivot_id=pivot_id, via_session=via_session,
            target_cidr=target_cidr, socks_port=socks_port,
            sandbox=sandbox,
        )
        _sb: Any = sandbox
        if not hasattr(_sb, "_pivots"):
            _sb._pivots = {}
        _sb._pivots[pivot_id] = pivot
        return pivot

    def smart_route(self, url: str) -> int | None:
        """If `url`'s host falls within self.target_cidr, return self.socks_port.
        Otherwise return None — caller routes direct."""
        match = _HOST_FROM_URL_RE.match(url)
        if not match:
            return None
        host = match.group(1)
        try:
            host_ip = ipaddress.ip_address(host)
        except ValueError:
            return None
        target_net = ipaddress.ip_network(self.target_cidr, strict=False)
        if host_ip in target_net:
            return self.socks_port
        return None

    def stop(self) -> None:
        if self._stopped:
            return
        if self.via_session in self.sandbox._sessions:
            self.sandbox._sessions[self.via_session].run(
                f"pkill -f 'ssh -D 127.0.0.1:{self.socks_port}' || true", timeout=10,
            )
        _sb: Any = self.sandbox
        if hasattr(_sb, "_pivots"):
            _sb._pivots.pop(self.pivot_id, None)
        self._stopped = True
