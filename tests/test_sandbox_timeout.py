"""Sandbox.execute(timeout=N) wraps the command with GNU coreutils
`timeout` so a hung tool (nmap -A on a giant scope, sqlmap on a bad
target) doesn't freeze the engagement. Exit code 124 = timed out
(timeout(1) convention)."""

import warnings
from unittest.mock import MagicMock, patch

from hellhound.sandbox.docker_sandbox import Sandbox


def _mock_container(exec_output: bytes = b"", exit_code: int = 0) -> MagicMock:
    container = MagicMock()
    container.id = "x"
    res = MagicMock()
    res.exit_code = exit_code
    res.output = exec_output
    container.exec_run.return_value = res
    return container


def test_execute_with_timeout_wraps_cmd_with_coreutils_timeout() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.execute("nmap -A target.htb", timeout=30)

    args = container.exec_run.call_args
    # First positional / `cmd=` kwarg should contain "timeout"
    cmd = args.kwargs.get("cmd", args.args[0] if args.args else None)
    assert cmd is not None
    # Expect the command to start with the `timeout` binary
    assert cmd[0] == "timeout", f"expected first arg to be 'timeout', got: {cmd[:3]}"
    # The duration must be present (as a string of seconds)
    assert "30" in cmd
    # The wrapped user command must still reach the inner bash -c
    inner = " ".join(cmd)
    assert "nmap -A target.htb" in inner


def test_execute_without_timeout_does_not_wrap() -> None:
    """Backward-compat: a call without timeout uses the original code path."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.execute("echo hi")  # no timeout

    cmd = container.exec_run.call_args.kwargs.get("cmd")
    assert cmd is not None
    assert cmd[0] != "timeout"
    assert cmd[0] == "/bin/bash"


def test_execute_with_timeout_zero_does_not_wrap() -> None:
    """0 or negative → treat as disabled to avoid pathological behavior."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.execute("echo hi", timeout=0)

    cmd = container.exec_run.call_args.kwargs.get("cmd")
    assert cmd[0] != "timeout"


def test_execute_no_longer_warns_about_unimplemented_timeout() -> None:
    """The TODO warning was the symptom of the missing feature — gone now."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            sb.execute("echo hi", timeout=30)
        todo_warnings = [
            w for w in caught
            if "Sandbox.execute(timeout=...)" in str(w.message)
        ]
        assert not todo_warnings
