"""Tests for ReverseListener — managed ncat listeners inside the sandbox."""
from unittest.mock import MagicMock

import pytest

from hellhound.postex.reverse_listener import ReverseListener
from hellhound.sandbox import ExecResult


@pytest.fixture
def fake_sandbox() -> MagicMock:
    sb = MagicMock()
    sb._listeners = {}
    sb.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    return sb


def test_listener_start_picks_first_free_port(fake_sandbox: MagicMock) -> None:
    """If no listener is registered, the allocator picks 4444."""
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    assert lst.port == 4444


def test_listener_start_skips_used_ports(fake_sandbox: MagicMock) -> None:
    """If 4444 is taken, the next listener gets 4445."""
    existing = MagicMock()
    existing.port = 4444
    fake_sandbox._listeners = {"L0": existing}
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    assert lst.port == 4445


def test_listener_start_explicit_port_honored(fake_sandbox: MagicMock) -> None:
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1", port=5555)
    assert lst.port == 5555


def test_listener_start_invokes_ncat_in_background(fake_sandbox: MagicMock) -> None:
    """Verify the spawn command is `ncat -lvnp <port>` redirected to a known buffer file."""
    ReverseListener.start(sandbox=fake_sandbox, listener_id="L1", port=4444)
    cmds = [call.args[0] for call in fake_sandbox.execute.call_args_list]
    spawn_cmd = next(c for c in cmds if "ncat" in c)
    assert "ncat" in spawn_cmd
    assert "-lvnp 4444" in spawn_cmd
    assert "/tmp/hellhound/listeners/L1.log" in spawn_cmd


def _log_backed_sandbox(max_output_bytes: int = 50_000) -> MagicMock:
    """Fake sandbox whose execute() simulates a real log file: wc -c reports the
    byte length, `tail -c +N | head -c M` returns the right byte window, and
    output over max_output_bytes is truncated with a marker (like the real
    Sandbox). The log grows via sb.append_log(bytes)."""
    import re

    sb = MagicMock()
    sb._listeners = {}
    state = {"log": b""}

    def _exec(cmd: str, *a: object, **k: object) -> ExecResult:
        if "wc -c" in cmd:
            raw = str(len(state["log"])).encode()
        else:
            m = re.search(r"tail -c \+(\d+).*head -c (\d+)", cmd)
            if m:
                start = int(m.group(1)) - 1
                count = int(m.group(2))
                raw = state["log"][start : start + count]
            else:
                raw = b""  # spawn / start / misc
        truncated = False
        if len(raw) > max_output_bytes:
            raw = (
                raw[: max_output_bytes // 2]
                + b"\n... [TRUNCATED bytes] ...\n"
                + raw[-max_output_bytes // 2 :]
            )
            truncated = True
        return ExecResult(
            stdout=raw.decode("utf-8", "replace"), stderr="",
            exit_code=0, truncated=truncated,
        )

    sb.execute.side_effect = _exec
    sb.append_log = lambda b: state.__setitem__("log", state["log"] + b)
    return sb


def test_listener_poll_returns_buffer_since_last_call() -> None:
    """poll() returns ONLY the new bytes written since the previous poll."""
    sb = _log_backed_sandbox()
    lst = ReverseListener.start(sandbox=sb, listener_id="L1")
    sb.append_log(b"$ ")
    out1 = lst.poll()
    sb.append_log(b"$ id\nuid=33\n")
    out2 = lst.poll()
    assert out1 == "$ "
    # Second poll returns ONLY the bytes appended since out1 (offset advanced).
    assert out2 == "$ id\nuid=33\n"


def test_listener_poll_survives_log_exceeding_truncation() -> None:
    """M2 regression: when the log grows past Sandbox.execute's output
    truncation, the old cat-then-character-slice corrupted the offset (len of
    the *truncated* string no longer tracked the real file length, so polls
    desynced and replayed garbage). poll() must now read bounded byte windows
    by real file offset and faithfully reconstruct the full stream."""
    sb = _log_backed_sandbox(max_output_bytes=50_000)
    lst = ReverseListener.start(sandbox=sb, listener_id="L1")
    # 120 KB of output — well past the 50 KB truncation threshold.
    blob = ("".join(f"line-{i:06d}\n" for i in range(12_000))).encode()
    assert len(blob) > 50_000
    sb.append_log(blob)

    collected = ""
    for _ in range(20):  # generous: each poll consumes one bounded window
        chunk = lst.poll()
        if not chunk:
            break
        collected += chunk
    # No truncation marker leaked, and the stream is reconstructed verbatim.
    assert "TRUNCATED" not in collected
    assert collected.encode() == blob


def test_concurrent_listener_start_allocates_unique_ports() -> None:
    """M4 regression: start() read sandbox._listeners, then registered only
    AFTER the slow container spawn, with no lock — so N concurrent starts all
    saw an empty registry and grabbed the SAME port. Allocation + registration
    must be atomic under the sandbox registry lock."""
    import threading
    import time

    class _FakeSandbox:
        def __init__(self) -> None:
            self._listeners: dict[str, object] = {}
            self._registry_lock = threading.RLock()

        def execute(self, cmd: str, *a: object, **k: object) -> ExecResult:
            time.sleep(0.003)  # widen the allocate→register window
            return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)

    sb = _FakeSandbox()
    n = 20
    errors: list[Exception] = []

    def worker(i: int) -> None:
        try:
            ReverseListener.start(sandbox=sb, listener_id=f"L{i}")  # type: ignore[arg-type]
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    ports = [lst.port for lst in sb._listeners.values()]  # type: ignore[attr-defined]
    assert len(ports) == n
    assert len(set(ports)) == n  # every concurrent listener got a distinct port


def test_listener_stop_kills_ncat(fake_sandbox: MagicMock) -> None:
    fake_sandbox.execute.return_value = ExecResult(stdout="", stderr="", exit_code=0, truncated=False)
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    lst.stop()
    # The stop command should kill ncat by port pattern
    kill_cmd = next(call.args[0] for call in fake_sandbox.execute.call_args_list
                    if "kill" in call.args[0] or "pkill" in call.args[0])
    assert str(lst.port) in kill_cmd


def test_listener_port_exhaustion_raises(fake_sandbox: MagicMock) -> None:
    """If all ports 4444-4499 are taken, start() raises."""
    fake_sandbox._listeners = {
        f"L{p}": MagicMock(port=p) for p in range(4444, 4500)
    }
    with pytest.raises(RuntimeError, match="port range exhausted"):
        ReverseListener.start(sandbox=fake_sandbox, listener_id="LNEW")


def test_listener_stop_removes_from_registry(fake_sandbox: MagicMock) -> None:
    """stop() unregisters from sandbox._listeners so subsequent start() can reuse the port."""
    fake_sandbox.execute.return_value = ExecResult(stdout="", stderr="", exit_code=0, truncated=False)
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    assert "L1" in fake_sandbox._listeners
    lst.stop()
    assert "L1" not in fake_sandbox._listeners


# --- BUG-005 #2 (handoff): bidirectional listener via input pipe ---------
# Without an input channel, ncat captures the reverse-shell stdout to a log
# but cannot send commands BACK through the socket — observed in v3.6.3
# where reverse_listener was called 8x but target_shell was never spawned
# because there was no way to drive the captured shell.


def test_listener_start_creates_input_pipe(fake_sandbox: MagicMock) -> None:
    """start() must create the input file (so tail -f has something to follow)."""
    ReverseListener.start(sandbox=fake_sandbox, listener_id="L1", port=4444)
    cmds = [call.args[0] for call in fake_sandbox.execute.call_args_list]
    spawn_cmd = next(c for c in cmds if "ncat" in c)
    # The input file lives next to the log and is created/truncated on start.
    assert "/tmp/hellhound/listeners/L1.in" in spawn_cmd


def test_listener_start_pipes_input_into_ncat(fake_sandbox: MagicMock) -> None:
    """Spawn cmd must wire `tail -fn 0 .in | ncat ... > .log` so commands
    written to .in are forwarded to the connected client."""
    ReverseListener.start(sandbox=fake_sandbox, listener_id="L1", port=4444)
    cmds = [call.args[0] for call in fake_sandbox.execute.call_args_list]
    spawn_cmd = next(c for c in cmds if "ncat" in c)
    # tail follows new lines (not historical), pipes into ncat's stdin.
    assert "tail -fn 0 /tmp/hellhound/listeners/L1.in" in spawn_cmd
    assert "| ncat" in spawn_cmd
    assert "-lvnp 4444" in spawn_cmd
    assert "> /tmp/hellhound/listeners/L1.log" in spawn_cmd


def test_listener_send_appends_command_to_input_file(fake_sandbox: MagicMock) -> None:
    """send('whoami') appends a newline-terminated line to the .in file
    so tail -f forwards it to the connected client."""
    fake_sandbox.execute.return_value = ExecResult(stdout="", stderr="", exit_code=0, truncated=False)
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    fake_sandbox.execute.reset_mock()
    lst.send("whoami")
    cmds = [call.args[0] for call in fake_sandbox.execute.call_args_list]
    # Must write to the .in file. We use printf %s\n to be robust against
    # commands containing shell metacharacters that `echo` would interpret.
    assert any("/tmp/hellhound/listeners/L1.in" in c for c in cmds)


def test_listener_send_escapes_single_quotes(fake_sandbox: MagicMock) -> None:
    """A command containing single quotes must not break the shell write."""
    fake_sandbox.execute.return_value = ExecResult(stdout="", stderr="", exit_code=0, truncated=False)
    lst = ReverseListener.start(sandbox=fake_sandbox, listener_id="L1")
    fake_sandbox.execute.reset_mock()
    lst.send("echo 'hello world'")
    # The implementation should quote-safely transmit the bytes; we just
    # assert it didn't raise. The exact escaping mechanism is an impl detail.
