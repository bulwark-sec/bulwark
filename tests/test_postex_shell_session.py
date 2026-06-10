"""Tests for ShellSession — the pexpect-backed PTY wrapper.

We mock pexpect.spawn at module level. Real PTY behavior is exercised by an
integration test in test_sandbox_tooling.py (deferred to a follow-up sprint —
this unit suite covers the lifecycle + boundary detection logic).
"""
import time
from unittest.mock import MagicMock

import pexpect
import pytest

from hellhound.postex.shell_session import ShellSession


@pytest.fixture
def fake_pexpect_child(monkeypatch: pytest.MonkeyPatch) -> MagicMock:
    """Return a MagicMock that stands in for pexpect.spawn return value."""
    child = MagicMock()
    child.exitstatus = None
    child.before = b""
    child.after = b""
    child.closed = False
    # Default: expect() succeeds and matches the prompt.
    child.expect.return_value = 0

    def _spawn(*_args: object, **_kwargs: object) -> MagicMock:
        return child

    monkeypatch.setattr("hellhound.postex.shell_session.pexpect.spawn", _spawn)
    return child


def test_session_spawn_initializes_prompt_sentinel(fake_pexpect_child: MagicMock) -> None:
    """On spawn, the session must send `PS1='BULWARK-PS1-$? '` so command
    boundaries can be detected via expect()."""
    ShellSession.spawn(cmd="bash", session_id="s1")
    sentinel_seen = any(
        "BULWARK-PS1" in str(call.args[0])
        for call in fake_pexpect_child.sendline.call_args_list
    )
    assert sentinel_seen, "PS1 sentinel was never sent to the child"


def test_session_run_returns_command_output(fake_pexpect_child: MagicMock) -> None:
    """run('whoami') sends the command and returns whatever appeared between the
    previous prompt and the next prompt sentinel."""
    fake_pexpect_child.before = b"hellhound\r\n"

    sess = ShellSession.spawn(cmd="bash", session_id="s1")
    output = sess.run("whoami", timeout=5)
    assert "hellhound" in output


def test_session_run_tracks_cwd(fake_pexpect_child: MagicMock) -> None:
    """After run('cd /tmp'), session.cwd should be '/tmp'. The session can either
    parse the prompt or run a follow-up `pwd` to populate cwd."""
    # 3 outputs: spawn() drain + run("cd /tmp") + _refresh_cwd's pwd
    outputs = iter([b"", b"\r\n", b"/tmp\r\n"])

    def expect_side_effect(*_args: object, **_kwargs: object) -> int:
        try:
            fake_pexpect_child.before = next(outputs)
        except StopIteration:
            fake_pexpect_child.before = b""
        return 0

    fake_pexpect_child.expect.side_effect = expect_side_effect

    sess = ShellSession.spawn(cmd="bash", session_id="s1")
    sess.run("cd /tmp", timeout=5)
    assert sess.cwd == "/tmp"


def test_session_close_terminates_process(fake_pexpect_child: MagicMock) -> None:
    sess = ShellSession.spawn(cmd="bash", session_id="s1")
    sess.close()
    fake_pexpect_child.close.assert_called_once()


def test_session_idle_expired_after_threshold(
    fake_pexpect_child: MagicMock,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A session that hasn't been touched in `idle_expiry_s` seconds reports expired=True."""
    sess = ShellSession.spawn(cmd="bash", session_id="s1", idle_expiry_s=1)

    # Freeze time forward past the idle threshold
    real_monotonic = time.monotonic
    base = real_monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: base + 2.0)

    assert sess.is_idle_expired() is True


def test_session_run_after_close_raises(fake_pexpect_child: MagicMock) -> None:
    sess = ShellSession.spawn(cmd="bash", session_id="s1")
    sess.close()
    with pytest.raises(RuntimeError, match="closed"):
        sess.run("whoami", timeout=5)


def test_session_spawn_timeout_closes_child_and_raises(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the shell never emits the prompt sentinel within `timeout`, spawn()
    must close the child and raise RuntimeError. Regression for the bug where
    a hung shell would leak a daemon child."""
    child = MagicMock()
    child.expect.side_effect = pexpect.TIMEOUT("never reached prompt")

    def _spawn(*_args: object, **_kwargs: object) -> MagicMock:
        return child

    monkeypatch.setattr("hellhound.postex.shell_session.pexpect.spawn", _spawn)

    with pytest.raises(RuntimeError, match="never reached prompt"):
        ShellSession.spawn(cmd="bash", session_id="s1", timeout=1)

    child.close.assert_called_once()


def test_session_run_timeout_closes_session_and_raises(
    fake_pexpect_child: MagicMock,
) -> None:
    """If a command's expect() times out, run() closes the session and raises
    RuntimeError. Regression for the half-alive session bug."""
    sess = ShellSession.spawn(cmd="bash", session_id="s1")

    fake_pexpect_child.expect.side_effect = pexpect.TIMEOUT("command never finished")

    with pytest.raises(RuntimeError, match="timed out"):
        sess.run("sleep 9999", timeout=1)

    # Session is now closed
    fake_pexpect_child.close.assert_called()


# --- RelayShellSession: drive a connected reverse-shell through a listener ---
# The bridge between reverse_listener (passive socket capture) and
# target_shell (interactive driving). Without this, the v3.6 listener →
# target_shell handoff is broken — observed in 10/10 v3.6 runs as
# "8 listeners, 0 sessions".


def test_relay_session_attach_returns_session_bound_to_listener() -> None:
    """attach(listener) returns a RelayShellSession whose session_id matches
    the listener_id (so the agent uses the same identifier across tools)."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L-abc123"
    listener.poll.return_value = ""

    sess = RelayShellSession.attach(listener=listener)

    assert sess.session_id == "L-abc123"
    assert sess._closed is False


def test_relay_session_run_sends_command_with_done_marker() -> None:
    """run('whoami') must send `whoami; echo <marker>-$?` so the remote shell
    emits a recognizable boundary marker after each command."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    # Pretend the listener immediately surfaces the marker (so run() returns).
    listener.poll.side_effect = [
        "hellhound\nBULWARK-DONE-deadbeef-0\n",
    ]

    sess = RelayShellSession.attach(listener=listener)
    sess.run("whoami", timeout=2)

    # The first send() call carries `whoami; echo BULWARK-DONE-...-$?`
    sent = listener.send.call_args_list[0].args[0]
    assert "whoami" in sent
    assert "BULWARK-DONE-" in sent
    assert "$?" in sent


def test_relay_session_run_returns_stdout_before_marker() -> None:
    """The output returned to the caller is everything BEFORE the marker line."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    listener.poll.side_effect = [
        "uid=0(root) gid=0(root)\nBULWARK-DONE-cafebabe-0\n",
    ]

    sess = RelayShellSession.attach(listener=listener)
    output = sess.run("id", timeout=2)

    assert "uid=0(root)" in output
    # The marker line is stripped — never leaks into the agent's view.
    assert "BULWARK-DONE-" not in output


def test_relay_session_run_polls_until_marker_appears() -> None:
    """run() must keep polling the listener while the remote command produces
    incremental output, accumulating until the marker is seen."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    # Three poll cycles: empty, partial, then marker.
    listener.poll.side_effect = [
        "",
        "partial output\n",
        "more output\nBULWARK-DONE-aaaa-0\n",
    ]

    sess = RelayShellSession.attach(listener=listener)
    output = sess.run("longjob", timeout=5)

    assert "partial output" in output
    assert "more output" in output
    # poll() was called more than once
    assert listener.poll.call_count >= 2


def test_relay_session_run_timeout_raises_when_marker_never_arrives() -> None:
    """If the marker never appears within the timeout, run() raises so the
    agent learns the shell is unresponsive (rather than silently hanging)."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    listener.poll.return_value = "noise\n"  # never contains the marker

    sess = RelayShellSession.attach(listener=listener)
    with pytest.raises(RuntimeError, match="timed out"):
        sess.run("hang", timeout=1)


def test_relay_session_close_stops_underlying_listener() -> None:
    """close() releases the listener so the port is freed for reuse."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    listener.poll.return_value = ""

    sess = RelayShellSession.attach(listener=listener)
    sess.close()

    listener.stop.assert_called_once()
    assert sess._closed is True


def test_relay_session_is_idle_expired_after_threshold(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """RelayShellSession honours the same idle-expiry contract as ShellSession."""
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    listener.poll.return_value = ""

    sess = RelayShellSession.attach(listener=listener, idle_expiry_s=1)

    real_monotonic = time.monotonic
    base = real_monotonic()
    monkeypatch.setattr(time, "monotonic", lambda: base + 2.0)

    assert sess.is_idle_expired() is True


def test_relay_session_run_after_close_raises() -> None:
    from hellhound.postex.shell_session import RelayShellSession

    listener = MagicMock()
    listener.listener_id = "L1"
    listener.poll.return_value = ""

    sess = RelayShellSession.attach(listener=listener)
    sess.close()
    with pytest.raises(RuntimeError, match="closed"):
        sess.run("whoami", timeout=2)
