"""ReverseListener — start/poll/stop ncat listeners inside the sandbox.

The listener binds to a port in the 4444-4499 range (allocated to avoid
collisions with the sandbox's own services or other concurrent listeners).
Output is redirected to /tmp/hellhound/listeners/<id>.log so polling is a
file read, not stream attachment. A companion .in file is fed into ncat's
stdin via `tail -fn 0`, so commands can be sent BACK through the socket
to a connected reverse-shell client (BUG-005 #2 handoff).
"""
import base64
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from hellhound.sandbox import Sandbox

_PORT_RANGE = range(4444, 4500)
_LOG_DIR = "/tmp/hellhound/listeners"
# Max bytes pulled per poll(). Kept well under Sandbox.execute's output
# truncation so a single poll's read is never truncated (which would corrupt
# the byte offset). A busy shell just takes a few polls to drain. (M2.)
_POLL_MAX_BYTES = 32_768


@dataclass
class ReverseListener:
    listener_id: str
    port: int
    sandbox: "Sandbox"
    _read_offset: int = field(default=0, repr=False)
    _stopped: bool = False

    @classmethod
    def start(
        cls,
        *,
        sandbox: "Sandbox",
        listener_id: str,
        port: int | None = None,
    ) -> "ReverseListener":
        # Allocate the port AND register a placeholder listener atomically, so
        # two concurrent starts can't read the same free port and collide. The
        # slow container spawn happens afterwards, outside the lock. (M4.)
        listener = cls(listener_id=listener_id, port=port or 0, sandbox=sandbox)
        with sandbox._registry_lock:
            if port is None:
                used_ports = {lst.port for lst in sandbox._listeners.values()}
                port = next((p for p in _PORT_RANGE if p not in used_ports), -1)
                if port == -1:
                    raise RuntimeError(
                        f"reverse listener port range exhausted ({_PORT_RANGE.start}-{_PORT_RANGE.stop - 1})"
                    )
                listener.port = port
            sandbox._listeners[listener_id] = listener  # reserve the port

        # Spawn ncat backed by an input pipe so commands can flow BOTH ways:
        #   .in   ← agent writes commands here (via send())
        #   tail -fn 0 .in → forwards new lines into ncat stdin → connected client
        #   ncat → captures client stdout to .log → poll() reads from there
        # `tail -fn 0` starts at end-of-file so pre-existing content is
        # ignored; the file is also truncated by `: >` immediately before.
        log_path = f"{_LOG_DIR}/{listener_id}.log"
        input_path = f"{_LOG_DIR}/{listener_id}.in"
        spawn_cmd = (
            f"mkdir -p {_LOG_DIR}; "
            f": > {input_path}; "
            f'nohup bash -c "tail -fn 0 {input_path} | ncat -lvnp {port} > {log_path} 2>&1" &'
        )
        result = sandbox.execute(spawn_cmd)
        if result.exit_code != 0:
            # Spawn failed — release the reserved port so it can be reused.
            with sandbox._registry_lock:
                sandbox._listeners.pop(listener_id, None)
            raise RuntimeError(f"failed to start listener on :{port}: {result.stdout}")

        return listener

    def poll(self) -> str:
        """Return new bytes written to the listener log since last poll.

        Reads a bounded window starting at the real byte offset (`tail -c +N |
        head -c M`) and advances the offset by the file-measured byte count —
        never by len(stdout). The old `cat`-then-character-slice broke once the
        log passed Sandbox.execute's output truncation: the truncated string's
        length no longer matched the file, so the offset desynced. (M2.)
        """
        log_path = f"{_LOG_DIR}/{self.listener_id}.log"
        size_res = self.sandbox.execute(f"wc -c < {log_path} 2>/dev/null || echo 0")
        try:
            size = int((size_res.stdout or "0").strip().split()[0])
        except (ValueError, IndexError):
            size = 0
        # Log truncated / rotated under us → restart from the top.
        if self._read_offset > size:
            self._read_offset = 0
        if size <= self._read_offset:
            return ""
        to_read = min(size - self._read_offset, _POLL_MAX_BYTES)
        result = self.sandbox.execute(
            f"tail -c +{self._read_offset + 1} {log_path} 2>/dev/null | head -c {to_read}"
        )
        self._read_offset += to_read
        return result.stdout or ""

    def send(self, data: str) -> None:
        """Append `data` (newline-terminated if not already) to the input pipe.

        `tail -fn 0` watching the file forwards the new line into ncat's
        stdin, which sends it over the socket to the connected client.
        Uses base64 to be bulletproof against shell metacharacters in the
        payload — no escape-engineering required.
        """
        payload = data if data.endswith("\n") else data + "\n"
        encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        input_path = f"{_LOG_DIR}/{self.listener_id}.in"
        self.sandbox.execute(
            f"echo {encoded} | base64 -d >> {input_path}"
        )

    def stop(self) -> None:
        if self._stopped:
            return
        # Kill the ncat process by port. fuser is reliable, fall back to pkill.
        # Also kill the tail follower (otherwise it survives indefinitely).
        self.sandbox.execute(
            f"fuser -k {self.port}/tcp 2>/dev/null || pkill -f 'ncat.*-lvnp {self.port}' || true; "
            f"pkill -f 'tail -fn 0 {_LOG_DIR}/{self.listener_id}.in' || true"
        )
        self._stopped = True
        # Remove from registry. The sandbox's stop() also calls this, so guard.
        self.sandbox._listeners.pop(self.listener_id, None)
