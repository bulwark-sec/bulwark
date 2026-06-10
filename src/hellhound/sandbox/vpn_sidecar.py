"""VpnSidecar — a privileged companion container that holds the engagement VPN.

Why this exists
---------------
The Kali sandbox runs hardened (``cap_drop ALL``, ``no-new-privileges``) on a
Docker bridge (172.x), so a target on an HTB/pentest VPN can be *reached*
(outbound NAT works) but can never *connect back* — its packets have no route to
a 172.x address behind the host's NAT. That kills every callback primitive:
reverse shells, forced-auth NTLM capture, OOB DNS/HTTP.

The fix is to make the sandbox a first-class peer on the target network. This
sidecar container runs ``openvpn`` with the engagement's ``.ovpn`` and so owns a
``tun0`` with a target-reachable IP. The sandbox then **shares this container's
network namespace** (``network=container:<sidecar>``), inheriting ``tun0`` while
keeping its own hardening. Privilege separation: only THIS container holds
``NET_ADMIN`` + ``/dev/net/tun``; the sandbox stays ``cap_drop ALL``.

The sandbox's ``bridge_ip`` then resolves to this ``tun0`` IP, so all existing
callback code (reverse_listener LHOST, confirm_cmd_injection, esc8 listener_ip,
ScopeGuard.internal_ips) works unchanged against VPN targets.
"""
import contextlib
import re
import secrets
import time
from pathlib import Path
from typing import Any

from hellhound.sandbox.docker_sandbox import DEFAULT_IMAGE, DEFAULT_NETWORK, _docker_client

# Where the .ovpn is mounted (read-only) inside the sidecar.
_OVPN_BIND = "/etc/openvpn/hellhound.ovpn"
# Matches the IPv4 in `ip -4 -o addr show tun0` output:
#   "7: tun0    inet 10.10.14.23/23 brd ... scope global tun0\..."
_TUN_IP_RE = re.compile(r"inet\s+(\d{1,3}(?:\.\d{1,3}){3})")


class VpnSidecarError(RuntimeError):
    """Raised when the sidecar can't start or the tunnel never comes up."""


class VpnSidecar:
    """A container running openvpn whose netns the sandbox shares."""

    def __init__(self, image: str = DEFAULT_IMAGE, network: str = DEFAULT_NETWORK):
        self.image = image
        # The sidecar needs its own network for OUTBOUND (reach the VPN server +
        # internet); the tunnel it builds is what the sandbox actually uses.
        self.network = network
        self._name = f"hellhound-vpn-{secrets.token_hex(4)}"
        self._container: Any = None

    @property
    def name(self) -> str:
        return self._name

    def start(self, ovpn_path: str | Path) -> None:
        """Launch openvpn with ``ovpn_path`` mounted read-only.

        The container is privileged ONLY in the narrow sense it needs: the
        ``NET_ADMIN`` capability and the ``/dev/net/tun`` device, which the
        feasibility check confirmed Docker Desktop/WSL2 exposes. Runs as root
        (openvpn requires it to configure the tun device) — acceptable because
        this container runs no attacker-controlled tooling, only openvpn.
        """
        ovpn = Path(ovpn_path)
        if not ovpn.is_file():
            raise VpnSidecarError(f"ovpn config not found: {ovpn}")
        client = _docker_client()
        # Only one VPN connection to the target network can hold the tunnel
        # (HTB allows a single concurrent connection), so a sidecar left over
        # from a crashed/killed run STEALS the tunnel from this one — the
        # smarthire.htb run went "unreachable" mid-exploitation because a
        # 2-hour-old sidecar was still connected. Force-remove any pre-existing
        # `hellhound-vpn-*` containers before starting ours. Best-effort: a
        # daemon hiccup here must not block the engagement.
        with contextlib.suppress(Exception):
            for stale in client.containers.list(
                all=True, filters={"name": "hellhound-vpn-"}
            ):
                with contextlib.suppress(Exception):
                    stale.remove(force=True)
        try:
            self._container = client.containers.run(
                image=self.image,
                name=self._name,
                network=self.network,
                detach=True,
                remove=True,
                cap_add=["NET_ADMIN"],
                devices=["/dev/net/tun:/dev/net/tun:rwm"],
                volumes={str(ovpn.resolve()): {"bind": _OVPN_BIND, "mode": "ro"}},
                # --config holds embedded certs (HTB-style). Disable openvpn's
                # privilege-drop (it would chown the tun away mid-run in a
                # container) and keep it in the foreground as PID 1.
                command=["openvpn", "--config", _OVPN_BIND],
            )
        except Exception as exc:  # docker SDK raises a zoo of error types
            raise VpnSidecarError(f"failed to start VPN sidecar: {exc}") from exc

    def _exec(self, cmd: str) -> tuple[int, str]:
        """Run ``cmd`` in the sidecar, returning (exit_code, merged_output)."""
        if self._container is None:
            raise VpnSidecarError("sidecar not started")
        res = self._container.exec_run(cmd=["/bin/bash", "-c", cmd], demux=False)
        raw = res.output if isinstance(res.output, bytes) else b""
        return int(res.exit_code or 0), raw.decode("utf-8", "replace")

    @property
    def tun_ip(self) -> str:
        """The IPv4 the VPN assigned to ``tun0`` — the target-reachable LHOST.

        Raises VpnSidecarError if tun0 has no address yet (call wait_tun_up
        first)."""
        _code, out = self._exec("ip -4 -o addr show tun0 2>/dev/null")
        m = _TUN_IP_RE.search(out)
        if not m:
            raise VpnSidecarError(
                f"tun0 has no IPv4 yet (output: {out.strip()[:120]!r})"
            )
        return m.group(1)

    def wait_tun_up(self, timeout: float = 30.0, poll_interval: float = 1.0) -> str:
        """Poll until tun0 has an IP, then return it. Raise on timeout.

        openvpn takes a few seconds to negotiate; we poll rather than sleep a
        fixed amount so a fast handshake isn't penalised and a dead config
        fails loudly with the openvpn log tail.
        """
        deadline = timeout
        waited = 0.0
        while waited < deadline:
            try:
                return self.tun_ip
            except VpnSidecarError:
                time.sleep(poll_interval)
                waited += poll_interval
        # Surface the openvpn log so a bad .ovpn / auth failure is diagnosable.
        _code, log = self._exec("cat /var/log/openvpn.log 2>/dev/null || true")
        raise VpnSidecarError(
            f"tun0 did not come up within {timeout:.0f}s — VPN handshake failed. "
            f"openvpn tail: {log.strip()[-400:]!r}"
        )

    def stop(self) -> None:
        """Stop the sidecar (idempotent; ``remove=True`` auto-deletes it)."""
        if self._container is None:
            return
        # Already gone / daemon hiccup — nothing to clean up.
        with contextlib.suppress(Exception):
            self._container.stop(timeout=5)
        self._container = None
