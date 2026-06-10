"""Tests for RelayListener — managed impacket-ntlmrelayx wrapper."""
from unittest.mock import MagicMock

import pytest

from hellhound.postex.relay_listener import RelayListener
from hellhound.sandbox import ExecResult


@pytest.fixture
def fake_sandbox() -> MagicMock:
    sb = MagicMock()
    sb._relay_listeners = {}
    sb.execute.return_value = ExecResult(
        stdout="12345\n", stderr="", exit_code=0, truncated=False,
    )
    return sb


def test_relay_listener_start_registers_in_sandbox(fake_sandbox: MagicMock) -> None:
    """start() must add itself to sandbox._relay_listeners."""
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    assert fake_sandbox._relay_listeners["R1"] is lst
    assert lst.listener_id == "R1"
    assert lst.mode == "adcs_http"


def test_relay_listener_stop_idempotent(fake_sandbox: MagicMock) -> None:
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    lst.stop()
    lst.stop()  # second call no-op, no exception
    assert lst._stopped is True


def test_relay_listener_stop_removes_from_registry(fake_sandbox: MagicMock) -> None:
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    lst.stop()
    assert "R1" not in fake_sandbox._relay_listeners


def test_relay_listener_start_builds_adcs_cmd(fake_sandbox: MagicMock) -> None:
    """ADCS HTTP mode flags include --adcs --template + listener bind."""
    RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
        template="DomainController",
    )
    cmds = [call.args[0] for call in fake_sandbox.execute.call_args_list]
    spawn = next(c for c in cmds if "impacket-ntlmrelayx" in c)
    assert "--adcs" in spawn
    assert "--template DomainController" in spawn
    assert "-t http://10.0.0.1/certsrv/certfnsh.asp" in spawn
    assert "--interface-ip 10.0.0.99" in spawn
    assert "--output-file /tmp/hellhound/relay/R1.log" in spawn
    assert "--no-multirelay" in spawn
    assert "-smb2support" in spawn
    assert "echo $! > /tmp/hellhound/relay/R1.pid" in spawn
    assert "/tmp/hellhound/relay/R1-out" in spawn  # mkdir for output dir


def test_relay_listener_start_builds_ldaps_cmd(fake_sandbox: MagicMock) -> None:
    RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R2",
        mode="ldaps",
        relay_target="ldaps://10.0.0.1",
        listener_ip="10.0.0.99",
    )
    spawn = next(c for c in (call.args[0] for call in fake_sandbox.execute.call_args_list)
                 if "impacket-ntlmrelayx" in c)
    assert "-t ldaps://10.0.0.1" in spawn
    assert "--escalate-user" in spawn
    assert "--no-da" in spawn
    assert "--interface-ip 10.0.0.99" in spawn


def test_relay_listener_start_builds_smb_cmd(fake_sandbox: MagicMock) -> None:
    RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R3",
        mode="smb",
        relay_target="smb://10.0.0.1",
        listener_ip="10.0.0.99",
    )
    spawn = next(c for c in (call.args[0] for call in fake_sandbox.execute.call_args_list)
                 if "impacket-ntlmrelayx" in c)
    assert "-t smb://10.0.0.1" in spawn
    assert "--no-multirelay" in spawn


def test_relay_listener_start_raises_on_spawn_failure(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.return_value = ExecResult(
        stdout="ntlmrelayx not found", stderr="", exit_code=127, truncated=False,
    )
    with pytest.raises(RuntimeError, match="failed to start relay listener"):
        RelayListener.start(
            sandbox=fake_sandbox,
            listener_id="R4",
            mode="adcs_http",
            relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
            listener_ip="10.0.0.99",
        )


def test_relay_listener_stop_kills_by_pid(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    # First call (start spawn) returns success. Subsequent stop kill cmd captured.
    fake_sandbox.execute.return_value = ExecResult(
        stdout="", stderr="", exit_code=0, truncated=False,
    )
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R5",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    lst.stop()
    kill_cmd = next(call.args[0] for call in fake_sandbox.execute.call_args_list
                    if "kill" in call.args[0])
    assert "/tmp/hellhound/relay/R5.pid" in kill_cmd


def test_relay_listener_poll_returns_delta_since_last_call(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    # 1st execute = spawn (Task 2); poll calls follow.
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),       # spawn
        ExecResult(stdout="[*] Setting up SMB Server\n", exit_code=0,         # poll 1
                   stderr="", truncated=False),
        ExecResult(stdout="[*] Setting up SMB Server\n[*] Saved certificate in file /tmp/hellhound/relay/R1-out/DC01$.pfx\n",
                   exit_code=0, stderr="", truncated=False),                  # poll 2
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    out1 = lst.poll()
    out2 = lst.poll()
    assert "Setting up SMB Server" in out1
    assert "Saved certificate" in out2
    # Second poll returns ONLY the delta (no duplicated "Setting up").
    assert "Setting up SMB Server" not in out2


def test_relay_listener_poll_empty_log_returns_empty(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),  # spawn
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),  # poll
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    assert lst.poll() == ""


def test_relay_listener_artifacts_finds_pfx(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),  # spawn
        ExecResult(stdout="DC01$.pfx\n", exit_code=0, stderr="", truncated=False),  # ls
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    art = lst.artifacts()
    assert art["pfx"] == "/tmp/hellhound/relay/R1-out/DC01$.pfx"


def test_relay_listener_artifacts_finds_b64(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="cert_DC01.b64\n", exit_code=0, stderr="", truncated=False),
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    art = lst.artifacts()
    assert art["cert_b64"] == "/tmp/hellhound/relay/R1-out/cert_DC01.b64"


def test_relay_listener_artifacts_finds_secrets(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="WIN-DC01.sam\nWIN-DC01.secrets\n", exit_code=0, stderr="", truncated=False),
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="smb",
        relay_target="smb://10.0.0.1",
        listener_ip="10.0.0.99",
    )
    art = lst.artifacts()
    assert art["secrets"] == "/tmp/hellhound/relay/R1-out/WIN-DC01.secrets"


def test_relay_listener_artifacts_empty_when_no_files(fake_sandbox: MagicMock) -> None:
    from hellhound.sandbox import ExecResult
    fake_sandbox.execute.side_effect = [
        ExecResult(stdout="", stderr="", exit_code=0, truncated=False),
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # empty ls
    ]
    lst = RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target="http://10.0.0.1/certsrv/certfnsh.asp",
        listener_ip="10.0.0.99",
    )
    assert lst.artifacts() == {}


def test_relay_listener_start_quotes_relay_target_against_injection(fake_sandbox: MagicMock) -> None:
    """A malicious relay_target with shell metacharacters should be quoted,
    not interpolated raw into the bash wrapper."""
    RelayListener.start(
        sandbox=fake_sandbox,
        listener_id="R1",
        mode="adcs_http",
        relay_target='http://10.0.0.1/foo";echo PWN;"',
        listener_ip="10.0.0.99",
    )
    spawn = next(c for c in (call.args[0] for call in fake_sandbox.execute.call_args_list)
                 if "impacket-ntlmrelayx" in c)
    # Quoted form contains the metacharacters as literal text, not as a
    # shell command. The exact shlex.quote output is single-quoted.
    assert "'http://10.0.0.1/foo\";echo PWN;\"'" in spawn
    # And the bare PWN injection is not present as a standalone command.
    assert "& echo PWN" not in spawn
    assert ";echo PWN;" not in spawn or "'" in spawn  # if present, must be inside quotes
