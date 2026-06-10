"""ShellSession — stateful PTY wrapper around pexpect.spawn.

Why a session: the existing `execute()` tool runs each command in a fresh
shell, so `cd /tmp; export FOO=1` and a follow-up `pwd; echo $FOO` from
the agent see neither the cwd change nor the env var. Post-foothold the
agent needs to maintain state on the target — that's what ShellSession
provides.

Boundary detection: every spawned shell sets PS1 to a known sentinel
'BULWARK-PS1-$? ' so each `run(cmd)` can `expect()` that exact string
and treat everything before it as the command output.

`RelayShellSession` is the bridge between a connected reverse-shell
(captured by ReverseListener) and the same `run/close/cwd` interface —
agent drives the remote shell by sending into the listener's input pipe
and polling its output for a per-command done marker.
"""
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

try:
    import pexpect
except ImportError:  # pexpect needs a Unix PTY (termios/pty) — absent on native Windows
    pexpect = None

if TYPE_CHECKING:
    from hellhound.postex.reverse_listener import ReverseListener

_PROMPT_SENTINEL = "BULWARK-PS1-"
# Regex matches the sentinel + the previous command's exit code + space.
_PROMPT_REGEX = re.compile(rb"BULWARK-PS1-(\d+) ")

# Verbs that change the working directory — trigger a follow-up pwd.
_CWD_VERBS = {"cd", "pushd", "popd"}


@dataclass
class ShellSession:
    """A pexpect-backed PTY shell session with cwd + last-activity tracking."""

    session_id: str
    spawn_cmd: str
    idle_expiry_s: int = 300
    _child: Any = field(default=None, repr=False)
    _last_activity: float = field(default_factory=time.monotonic)
    _cwd: str = "/"
    _closed: bool = False

    @classmethod
    def spawn(
        cls,
        *,
        cmd: str,
        session_id: str,
        idle_expiry_s: int = 300,
        timeout: int = 30,
    ) -> "ShellSession":
        """Spawn `cmd` (e.g. 'bash', 'ssh user@host', 'docker exec -it X bash')
        and return a session ready to accept run() calls.

        On spawn, sets PS1 to the sentinel so subsequent run() calls can use
        expect(_PROMPT_REGEX) to find command boundaries.
        """
        if pexpect is None:
            raise RuntimeError(
                "interactive shell sessions require a Unix host (pexpect/PTY) — "
                "unavailable on this platform"
            )
        child = pexpect.spawn(cmd, timeout=timeout, encoding=None)
        # Force a known prompt. Disable echo so the output stays clean.
        child.sendline("unset PROMPT_COMMAND")
        child.sendline(f"export PS1='{_PROMPT_SENTINEL}$? '")
        child.sendline("stty -echo")

        # Drain any startup banner + the echo of our PS1-setting commands.
        # Without this, the first run() call's expect() would match the
        # leftover startup sentinel, returning banner garbage instead of
        # the command output. Off-by-one in every subsequent run().
        try:
            child.expect(_PROMPT_REGEX, timeout=timeout)
        except pexpect.TIMEOUT:
            child.close()
            raise RuntimeError(
                f"shell session '{session_id}' never reached prompt within {timeout}s"
            ) from None

        return cls(
            session_id=session_id,
            spawn_cmd=cmd,
            idle_expiry_s=idle_expiry_s,
            _child=child,
        )

    def run(self, command: str, *, timeout: int = 30) -> str:
        """Send `command` to the shell and return its stdout (up to next prompt)."""
        if self._closed or self._child is None:
            raise RuntimeError(f"session '{self.session_id}' is closed")

        self._child.sendline(command.encode("utf-8"))
        try:
            self._child.expect(_PROMPT_REGEX, timeout=timeout)
        except (pexpect.TIMEOUT, pexpect.EOF) as exc:
            self.close()
            raise RuntimeError(
                f"session '{self.session_id}' timed out / EOF on '{command}'"
            ) from exc

        raw: bytes = self._child.before or b""
        output = raw.decode("utf-8", errors="replace")
        # Strip the echo of the command (when present): the first non-empty line
        # of `before`. Robust to multi-line PTY wrapping and async stty -echo.
        lines = output.splitlines()
        if lines and lines[0].strip() == command.strip():
            output = "\n".join(lines[1:])

        self._last_activity = time.monotonic()
        # Refresh cwd if the user just changed it (heuristic: any cd/pushd/popd).
        verb = command.lstrip().split(" ", 1)[0]
        if verb in _CWD_VERBS:
            self._refresh_cwd(timeout=timeout)

        return output

    def _refresh_cwd(self, *, timeout: int) -> None:
        if self._closed or self._child is None:
            return
        self._child.sendline(b"pwd")
        try:
            self._child.expect(_PROMPT_REGEX, timeout=timeout)
        except (pexpect.TIMEOUT, pexpect.EOF):
            # Best-effort: keep previous cwd value if pwd refresh fails.
            return
        raw: bytes = self._child.before or b""
        text = raw.decode("utf-8", errors="replace").strip()
        # The output may contain 'pwd\n<the path>'; take the last non-empty line.
        for line in reversed(text.splitlines()):
            stripped = line.strip()
            if stripped and stripped != "pwd":
                self._cwd = stripped
                return

    @property
    def cwd(self) -> str:
        return self._cwd

    def is_idle_expired(self) -> bool:
        return (time.monotonic() - self._last_activity) > self.idle_expiry_s

    def close(self) -> None:
        if self._child is not None and not self._closed:
            self._child.close(force=True)
        self._closed = True


# Marker pattern for RelayShellSession. We send `<cmd>; echo <marker>-$?`
# and the remote shell echoes the marker followed by the exit code. The
# regex captures any random suffix + exit code so the parser does not
# need to know which exact marker was emitted (one command in flight at
# a time keeps this unambiguous).
_RELAY_MARKER_RE = re.compile(r"BULWARK-DONE-[\w]+-(\d+)")


@dataclass
class RelayShellSession:
    """Drive a connected reverse-shell through a ReverseListener's input pipe.

    The listener captures the client's stdout into a log file (poll()) and
    forwards lines written to its input pipe (send()) over the socket. We
    layer a `<cmd>; echo MARKER-$?` framing on top to detect command
    boundaries, mirroring the PS1-sentinel trick used by ShellSession.

    Same public interface as ShellSession (run / close / cwd /
    is_idle_expired) so target_shell can dispatch through either backend
    transparently.
    """

    session_id: str
    listener: "ReverseListener" = field(repr=False)
    idle_expiry_s: int = 300
    poll_interval_s: float = 0.2
    _last_activity: float = field(default_factory=time.monotonic)
    _cwd: str = "/"
    _closed: bool = False

    @classmethod
    def attach(
        cls,
        *,
        listener: "ReverseListener",
        idle_expiry_s: int = 300,
        poll_interval_s: float = 0.2,
    ) -> "RelayShellSession":
        return cls(
            session_id=listener.listener_id,
            listener=listener,
            idle_expiry_s=idle_expiry_s,
            poll_interval_s=poll_interval_s,
        )

    @property
    def spawn_cmd(self) -> str:
        """Compatibility shim with ShellSession.spawn_cmd — used by the
        target_shell `list` action to label the session in the UI."""
        return f"<reverse-shell on listener {self.listener.listener_id}>"

    def run(self, command: str, *, timeout: int = 30) -> str:
        if self._closed:
            raise RuntimeError(f"session '{self.session_id}' is closed")

        marker = f"BULWARK-DONE-{secrets.token_hex(4)}"
        self.listener.send(f"{command}; echo {marker}-$?")

        deadline = time.monotonic() + timeout
        accumulated = ""
        while time.monotonic() < deadline:
            chunk = self.listener.poll()
            if chunk:
                accumulated += chunk
                m = _RELAY_MARKER_RE.search(accumulated)
                if m:
                    self._last_activity = time.monotonic()
                    output = accumulated[: m.start()].rstrip("\n")
                    # Strip the echoed command line if the remote PTY echoed
                    # it back (common with raw bash reverse shells).
                    lines = output.splitlines()
                    if lines and lines[0].strip() == command.strip():
                        output = "\n".join(lines[1:])
                    return output
            time.sleep(self.poll_interval_s)

        raise RuntimeError(
            f"session '{self.session_id}' timed out waiting for marker on '{command}'"
        )

    @property
    def cwd(self) -> str:
        return self._cwd

    def is_idle_expired(self) -> bool:
        return (time.monotonic() - self._last_activity) > self.idle_expiry_s

    def close(self) -> None:
        if not self._closed:
            self.listener.stop()
        self._closed = True
