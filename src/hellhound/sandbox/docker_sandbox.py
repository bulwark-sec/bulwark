"""Sandbox: hardened Docker container wrapper for executing Kali tools."""
# ruff: noqa: I001  -- keep `import docker` before `from docker.X` to avoid
# mypy "Module has no attribute from_env" on the partial docker package import.
import base64
import contextlib
import re
import secrets
import shlex
import threading
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from hellhound.postex.pivot import Pivot
    from hellhound.postex.relay_listener import RelayListener
    from hellhound.postex.reverse_listener import ReverseListener
    from hellhound.postex.shell_session import RelayShellSession, ShellSession

import docker
from docker.errors import APIError, DockerException
from docker.models.containers import Container

# Pinned, registry-hosted image so a fresh install auto-pulls instead of
# running a local 2.2 GB `docker build`. Bump the tag when docker/Dockerfile.kali
# changes and the publish-kali-image workflow pushes a new version.
DEFAULT_IMAGE = "ghcr.io/zertannax/hellhound-kali:kali-2026.05"
DEFAULT_NETWORK = "ops-net"
DEFAULT_MAX_OUTPUT_BYTES = 50_000  # ~12k tokens, safe for context

# IPv4 in `ip -4 -o addr show tun0` output (VPN-sidecar mode). Local copy to
# avoid a circular import with vpn_sidecar (which imports from this module).
_TUN_IP_RE = re.compile(r"inet\s+(\d{1,3}(?:\.\d{1,3}){3})")


def _docker_client() -> Any:
    """Single chokepoint for ``docker.from_env()``.

    The docker SDK ships without type stubs, so every call site otherwise needs
    the same ``# type: ignore[attr-defined]``. Centralise it here.
    """
    return docker.from_env()  # type: ignore[attr-defined]


@dataclass
class ExecResult:
    stdout: str
    stderr: str
    exit_code: int
    truncated: bool


@dataclass(frozen=True)
class DockerStatus:
    """Result of the Docker preflight — ok plus an actionable reason on failure."""

    ok: bool
    reason: str


def docker_status() -> DockerStatus:
    """Probe the local Docker daemon and classify the failure mode.

    Docker is the one hard prerequisite for an engagement (the sandbox runs
    Kali tools in a hardened container). When it's missing we must say so
    loudly with a fix — never degrade silently (AGENTS.md rule 6). The web
    UI calls this via /api/util/docker-status to warn before the operator
    fills the engagement form; build_engagement calls it to fail fast.
    """
    try:
        client = _docker_client()
    except DockerException:
        return DockerStatus(
            ok=False,
            reason="docker is not installed or not configured — install Docker "
            "Desktop and relaunch",
        )
    try:
        client.ping()
    except Exception:
        return DockerStatus(
            ok=False,
            reason="docker daemon is not running — start Docker Desktop and retry",
        )
    return DockerStatus(ok=True, reason="")


class Sandbox:
    """Disposable hardened Kali container for running offensive tools."""

    def __init__(
        self,
        image: str,
        network: str,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
        timeout_default: int = 300,
        netns_container: str | None = None,
    ):
        self.image = image
        self.network = network
        # When set, the sandbox shares this container's network namespace
        # (a VpnSidecar) instead of attaching to `network`: it inherits the
        # sidecar's tun0 so callbacks from VPN targets are reachable. netns
        # sharing is exclusive — `network` is ignored in this mode.
        self.netns_container = netns_container
        self.max_output_bytes = max_output_bytes
        self.timeout_default = timeout_default
        self._container: Container | None = None
        self._name = f"hellhound-{secrets.token_hex(4)}"
        self._sessions: dict[str, ShellSession | RelayShellSession] = {}
        self._listeners: dict[str, ReverseListener] = {}
        self._relay_listeners: dict[str, RelayListener] = {}
        self._pivots: dict[str, Pivot] = {}
        # Guards the registries above against concurrent mutation: tool dispatch
        # (worker thread) registers sessions/listeners/pivots while stop() (the
        # manager thread, on operator-stop) iterates and clears them. (M4.)
        self._registry_lock = threading.RLock()
        # Normalized tech-stack keys already auto-recalled this session. A set
        # (not a bool) so a multi-host / AD box recalls lessons once per DISTINCT
        # stack — the first host no longer starves the rest. See vault handler.
        self._lessons_auto_inject_stacks: set[str] = set()
        # Capture-hint categories already nudged this engagement (R2) — keeps
        # the secret-leak nudges firing once each instead of every step.
        self._capture_hint_fired: set[str] = set()
        # Optional VpnSidecar whose netns this sandbox shares (set by
        # build_engagement in VPN mode). Stored as Any to avoid a circular
        # import; stop() tears it down so the single existing sandbox.stop()
        # call site cleans up both containers. Duck-typed: only .stop() is used.
        self._vpn_sidecar: Any = None

    def ensure_image(
        self, on_progress: Callable[[dict[str, Any]], None] | None = None
    ) -> bool:
        """Pull the sandbox image if it isn't present locally. Returns True if pulled.

        The Kali image is ~2.2 GB, so a fresh machine must fetch it from the
        registry on the first engagement — no manual `docker build`. The pull
        is streamed and each progress event is forwarded to ``on_progress`` so
        the web UI can render a download bar. A failed pull raises (no silent
        skip — AGENTS.md rule 6). Idempotent: a no-op once the image is local.
        """
        client = _docker_client()
        if client.images.list(name=self.image):
            return False
        # Split the ref into repo + tag. rsplit on the LAST colon, but only
        # treat it as a tag when it has no '/' (so a registry port like
        # localhost:5000/img stays part of the repo).
        if ":" in self.image and "/" not in self.image.rsplit(":", 1)[1]:
            repo, tag = self.image.rsplit(":", 1)
        else:
            repo, tag = self.image, "latest"
        try:
            for event in client.api.pull(
                repo, tag=tag, stream=True, decode=True
            ):
                if on_progress is not None:
                    on_progress(event)
        except APIError as exc:
            raise RuntimeError(
                f"failed to pull sandbox image '{self.image}': {exc}"
            ) from exc
        return True

    def start(self) -> None:
        # docker SDK has no PEP 561 stubs; mypy override in pyproject silences
        # the missing-imports error but per-attribute lookups still need ignore.
        self.ensure_image()
        client = _docker_client()
        # netns mode: join the sidecar's namespace (no bridge to create).
        # Otherwise attach to (and bootstrap) the bridge network as before.
        if self.netns_container is not None:
            network = f"container:{self.netns_container}"
        else:
            self._ensure_network(client)
            network = self.network
        self._container = client.containers.run(
            image=self.image,
            name=self._name,
            network=network,
            detach=True,
            remove=True,
            read_only=True,
            tmpfs={"/tmp": "size=512m"},
            cap_drop=["ALL"],
            security_opt=["no-new-privileges"],
            user="hellhound",
            command="sleep infinity",
        )

    def _ensure_network(self, client: object) -> None:
        """Auto-create the bridge network on first use.

        docker/compose.yml documents `docker network create ops-net` as
        a manual setup step, but a fresh install / a new machine has no
        way to know that — the symptom was a cryptic 404 on the very
        first engagement (network ops-net not found). Bootstrapping it
        here makes the first run Just Work.

        Tolerates the rare race where two engagements start at once:
        both see an empty list, both call create, the second gets
        409 Conflict — that's the post-condition we wanted anyway.
        """
        existing = client.networks.list(names=[self.network])  # type: ignore[attr-defined]
        if existing:
            return
        # Tolerate the rare race where another caller created the network
        # between our list and create — the post-condition we wanted.
        with contextlib.suppress(APIError):
            client.networks.create(self.network, driver="bridge")  # type: ignore[attr-defined]

    @property
    def bridge_ip(self) -> str:
        """The container's IP on its assigned bridge network (e.g. ops-net).

        This is the address a target reaches when the agent embeds an OOB
        callback URL inside a payload — distinct from the egress IP, which
        is the post-NAT public address the container looks like to the
        internet. ScopeGuard.internal_ips needs THIS address to allowlist
        target → sandbox callbacks.

        Always reloads container attrs first because Docker doesn't always
        populate NetworkSettings synchronously with the run() return.
        """
        if self._container is None:
            raise RuntimeError("sandbox not started")
        # VPN-sidecar mode: the reachable callback address is the tun0 IP the
        # VPN assigned (a target-routable address), NOT a docker bridge IP.
        # Read it from inside the shared netns. This is what makes every
        # downstream consumer (reverse_listener LHOST, confirm_cmd_injection,
        # esc8 listener_ip, ScopeGuard.internal_ips) work against VPN targets
        # with zero changes — they all already use bridge_ip.
        if self.netns_container is not None:
            res = self.execute("ip -4 -o addr show tun0 2>/dev/null")
            m = _TUN_IP_RE.search(res.stdout or "")
            if not m:
                raise RuntimeError(
                    "VPN sidecar tun0 has no IPv4 — the tunnel is down "
                    f"(output: {(res.stdout or '').strip()[:120]!r})"
                )
            return m.group(1)
        self._container.reload()
        networks = self._container.attrs.get("NetworkSettings", {}).get("Networks", {})
        if self.network not in networks:
            raise RuntimeError(
                f"container not attached to network '{self.network}' "
                f"(found: {sorted(networks.keys())})"
            )
        ip = networks[self.network].get("IPAddress") or ""
        if not ip:
            raise RuntimeError(
                f"container has no IPAddress on network '{self.network}'"
            )
        return ip

    def execute(self, cmd: str, timeout: int | None = None) -> ExecResult:
        if self._container is None:
            raise RuntimeError("sandbox not started")
        # Wallclock timeout enforcement via GNU coreutils `timeout`. We
        # can't kill a docker exec from the host (the SDK doesn't expose
        # exec_kill cleanly), so we let the container's own `timeout`
        # binary send SIGTERM after N seconds (then SIGKILL 5s later).
        # Exit code 124 = timed out (timeout(1) convention). The Kali
        # image ships coreutils so `timeout` is always present.
        if timeout is not None and timeout > 0:
            exec_cmd = [
                "timeout", "--kill-after=5", str(int(timeout)),
                "/bin/bash", "-c", cmd,
            ]
        else:
            exec_cmd = ["/bin/bash", "-c", cmd]
        exec_result = self._container.exec_run(
            cmd=exec_cmd,
            workdir="/tmp",
            demux=False,
        )
        # exec_result.output is bytes when demux=False
        raw = exec_result.output
        if not isinstance(raw, bytes):
            raw = b""
        truncated = False
        if len(raw) > self.max_output_bytes:
            head = raw[: self.max_output_bytes // 2]
            tail = raw[-self.max_output_bytes // 2 :]
            raw = (
                head
                + b"\n... [TRUNCATED " + str(len(raw)).encode() + b" bytes] ...\n"
                + tail
            )
            truncated = True
        # Explicit None check (avoid `or 0` which conflates 0 with None-as-falsy)
        exit_code = exec_result.exit_code if exec_result.exit_code is not None else 0
        return ExecResult(
            stdout=raw.decode("utf-8", errors="replace"),
            # stderr is merged into stdout when demux=False; field reserved
            # for future demux=True mode where stderr is captured separately.
            stderr="",
            exit_code=exit_code,
            truncated=truncated,
        )

    def stop(self) -> None:
        # Close any open sessions / listeners FIRST (they're inside the
        # container). Snapshot + clear the registries under the lock so an
        # in-flight dispatch registering a new session/listener can't race the
        # teardown (M4); the actual close()/stop() I/O runs outside the lock.
        with self._registry_lock:
            sessions = list(self._sessions.values())
            listeners = list(self._listeners.values())
            relays = list(self._relay_listeners.values())
            self._sessions.clear()
            self._listeners.clear()
            self._relay_listeners.clear()
            self._pivots.clear()
        for sess in sessions:
            with contextlib.suppress(Exception):
                sess.close()
        for lst in listeners:
            with contextlib.suppress(Exception):
                lst.stop()
        for relay in relays:
            with contextlib.suppress(Exception):
                relay.stop()

        if self._container is not None:
            with contextlib.suppress(Exception):
                self._container.kill()
            self._container = None

        # Tear down the VPN sidecar AFTER the sandbox releases its netns.
        if self._vpn_sidecar is not None:
            with contextlib.suppress(Exception):
                self._vpn_sidecar.stop()
            self._vpn_sidecar = None

    def upload_text(self, path: str, content: str) -> None:
        """Write ``content`` to ``path`` inside the sandbox.

        Uses base64 transfer to avoid shell-quoting issues with arbitrary
        text (newlines, single quotes, $, backticks, etc.). The path's
        parent directory is created if missing. Used by build_engagement
        to seed wordlists / config that the bundled Kali image doesn't
        ship.
        """
        if self._container is None:
            raise RuntimeError("sandbox not started")
        encoded = base64.b64encode(content.encode("utf-8")).decode("ascii")
        parent = path.rsplit("/", 1)[0] if "/" in path else "."
        cmd = (
            f"mkdir -p {shlex.quote(parent)} && "
            f"echo {shlex.quote(encoded)} | base64 -d > {shlex.quote(path)}"
        )
        result = self.execute(cmd)
        if result.exit_code != 0:
            raise RuntimeError(
                f"upload_text failed (exit {result.exit_code}): {result.stdout[:200]}"
            )

    @classmethod
    def default(cls, netns_container: str | None = None) -> "Sandbox":
        """Construct a Sandbox with the project defaults (hellhound/kali on ops-net).

        Pass ``netns_container`` (a running VpnSidecar's name) to make the
        sandbox share that container's network namespace instead of attaching
        to ops-net — used for VPN engagements so callbacks are reachable.
        """
        return cls(
            image=DEFAULT_IMAGE,
            network=DEFAULT_NETWORK,
            netns_container=netns_container,
        )
