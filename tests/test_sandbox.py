"""Tests for Sandbox lifecycle and execute() truncation. Uses mocked Docker SDK."""
from unittest.mock import MagicMock, patch

import pytest

from hellhound.sandbox.docker_sandbox import ExecResult, Sandbox


def _mock_container(exec_output: bytes = b"hello\n", exit_code: int = 0) -> MagicMock:
    container = MagicMock()
    container.id = "abc123"
    exec_result = MagicMock()
    exec_result.exit_code = exit_code
    exec_result.output = exec_output
    container.exec_run.return_value = exec_result
    return container


def test_start_creates_container() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        client.containers.run.return_value = _mock_container()
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        client.containers.run.assert_called_once()
        kwargs = client.containers.run.call_args.kwargs
        assert kwargs["image"] == "kali:hellhound"
        assert kwargs["network"] == "ops-net"
        assert kwargs["read_only"] is True
        assert kwargs["cap_drop"] == ["ALL"]
        assert kwargs["detach"] is True
        assert kwargs["remove"] is True
        assert kwargs["security_opt"] == ["no-new-privileges"]
        assert kwargs["user"] == "hellhound"
        assert kwargs["tmpfs"] == {"/tmp": "size=512m"}


def test_execute_returns_result() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container(exec_output=b"hello world\n", exit_code=0)
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        result = sb.execute("echo hello world")
        assert isinstance(result, ExecResult)
        assert result.stdout == "hello world\n"
        assert result.exit_code == 0
        assert result.truncated is False


def test_execute_truncates_long_output() -> None:
    huge = ("x" * 1000 + "\n").encode() * 100  # ~100k bytes
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        client.containers.run.return_value = _mock_container(exec_output=huge)
        sb = Sandbox(image="kali:hellhound", network="ops-net", max_output_bytes=10_000)
        sb.start()
        result = sb.execute("yes | head -c 100000")
        assert len(result.stdout) <= 10_000 + 200  # +small header for truncation marker
        assert result.truncated is True
        assert "TRUNCATED" in result.stdout


def test_execute_without_start_raises() -> None:
    sb = Sandbox(image="kali:hellhound", network="ops-net")
    with pytest.raises(RuntimeError, match="not started"):
        sb.execute("echo hi")


# --- BUG-006 #2: bridge_ip exposes the container's network-attached IP ----
# This is the IP a target reaches when the agent puts an OOB callback URL
# inside a payload (target → sandbox listener). It is NOT the egress IP
# (88.125.162.25) — that's what the container looks like to the internet
# AFTER NAT, not what's reachable from the target. Confirmed in v3.6.4
# run where allowlisting the egress IP did nothing useful.


def test_bridge_ip_returns_container_ip_on_assigned_network() -> None:
    """bridge_ip reads container.attrs['NetworkSettings']['Networks'][<network>]['IPAddress']."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        container.attrs = {
            "NetworkSettings": {
                "Networks": {
                    "ops-net": {"IPAddress": "172.18.0.5"},
                },
            },
        }
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        assert sb.bridge_ip == "172.18.0.5"


def test_bridge_ip_reloads_container_attrs_when_stale() -> None:
    """The IP isn't always populated immediately after start(). bridge_ip
    must call container.reload() before reading attrs so a freshly-started
    sandbox returns the right value on the first call."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        # Initially empty (Docker hadn't populated networking yet)
        container.attrs = {"NetworkSettings": {"Networks": {}}}

        def reload_populates_ip() -> None:
            container.attrs = {
                "NetworkSettings": {
                    "Networks": {"ops-net": {"IPAddress": "172.18.0.7"}},
                },
            }

        container.reload.side_effect = reload_populates_ip
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        assert sb.bridge_ip == "172.18.0.7"
        container.reload.assert_called()


def test_bridge_ip_without_start_raises() -> None:
    sb = Sandbox(image="kali:hellhound", network="ops-net")
    with pytest.raises(RuntimeError, match="not started"):
        _ = sb.bridge_ip


def test_bridge_ip_raises_when_network_not_attached() -> None:
    """Defensive: if the container is somehow missing from its declared
    network, fail loudly — don't silently return None / empty string and
    quietly break the ScopeGuard internal_ips contract."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        # ops-net not in the network list — simulating a misconfiguration.
        container.attrs = {
            "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2"}}},
        }
        container.reload.return_value = None  # reload doesn't fix it
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        with pytest.raises(RuntimeError, match="ops-net"):
            _ = sb.bridge_ip


def test_stop_kills_container() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.stop()
        container.kill.assert_called_once()


def test_stop_swallows_exceptions_from_kill() -> None:
    """stop() must NEVER raise — sandbox cleanup is best-effort."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        container.kill.side_effect = RuntimeError("container already gone")
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.stop()  # must not raise
        container.kill.assert_called_once()


def test_execute_with_timeout_wraps_with_coreutils_timeout() -> None:
    """v4.5+: timeout=N is enforced via GNU coreutils `timeout` inside the
    container — the warning that V0 emitted is gone, the cmd is wrapped."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()
        sb.execute("echo hi", timeout=30)
    cmd = container.exec_run.call_args.kwargs["cmd"]
    assert cmd[0] == "timeout"
    assert "30" in cmd


def test_default_uses_project_defaults() -> None:
    from hellhound.sandbox.docker_sandbox import DEFAULT_IMAGE

    sb = Sandbox.default()
    assert sb.image == DEFAULT_IMAGE
    assert sb.image.startswith("ghcr.io/")  # registry-hosted, not a local build
    assert sb.network == "ops-net"


@pytest.mark.integration
def test_real_sandbox_executes_echo() -> None:
    """Requires `hellhound/kali:latest` image and `ops-net` network present.

    Skipped by default; run with `uv run pytest -m integration`.
    """
    sb = Sandbox.default()
    sb.start()
    try:
        result = sb.execute("echo hellhound-smoke")
        assert result.exit_code == 0
        assert "hellhound-smoke" in result.stdout
    finally:
        sb.stop()


# --- upload_text (mocked) -----------------------------------------------


def test_upload_text_uses_base64_pipe() -> None:
    """Content is shipped via base64 → base64 -d > path so newlines /
    quotes / shell metachars in the content can't break the cmd."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="x", network="y")
        sb.start()
        sb.upload_text("/tmp/hellhound/wl/common.txt",
                       "admin\nlogin\nbackup.zip\n")
        cmd = container.exec_run.call_args[1]["cmd"]
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        assert "base64 -d" in cmd_str
        assert "/tmp/hellhound/wl/common.txt" in cmd_str
        assert "mkdir -p" in cmd_str
        import base64 as _b64
        assert _b64.b64encode(b"admin\nlogin\nbackup.zip\n").decode() in cmd_str


def test_upload_text_creates_parent_directory() -> None:
    """Wordlist seeding writes to /tmp/hellhound/wordlists/common.txt — the
    intermediate dirs don't exist on a fresh container."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="x", network="y")
        sb.start()
        sb.upload_text("/tmp/deep/nested/path/file.txt", "hello")
        cmd = container.exec_run.call_args[1]["cmd"]
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        # shlex.quote leaves plain paths unquoted — match the bare form.
        assert "mkdir -p /tmp/deep/nested/path" in cmd_str


def test_upload_text_raises_on_nonzero_exit() -> None:
    """Failed write (e.g. read-only mount) surfaces as RuntimeError so the
    caller — usually build_engagement — can decide best-effort vs fatal."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container(exec_output=b"Permission denied", exit_code=1)
        client.containers.run.return_value = container
        sb = Sandbox(image="x", network="y")
        sb.start()
        with pytest.raises(RuntimeError, match="upload_text failed"):
            sb.upload_text("/readonly/path", "x")


def test_upload_text_without_start_raises() -> None:
    sb = Sandbox(image="x", network="y")
    with pytest.raises(RuntimeError, match="not started"):
        sb.upload_text("/tmp/x", "y")


def test_upload_text_handles_special_chars() -> None:
    """Content with newlines, single/double quotes, backticks, $ must
    survive transit unchanged thanks to base64."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        container = _mock_container()
        client.containers.run.return_value = container
        sb = Sandbox(image="x", network="y")
        sb.start()
        nasty = "line1\n'quoted'\n\"double\"\n`tick`\n$VAR\n"
        sb.upload_text("/tmp/nasty", nasty)
        cmd = container.exec_run.call_args[1]["cmd"]
        cmd_str = " ".join(cmd) if isinstance(cmd, list) else cmd
        assert "$VAR" not in cmd_str
        assert "`tick`" not in cmd_str
        sb.stop()


def test_sandbox_stop_closes_open_sessions() -> None:
    """When the sandbox is stopped, every registered ShellSession is closed."""
    from unittest.mock import MagicMock

    sb = Sandbox.default()
    fake1 = MagicMock()
    fake2 = MagicMock()
    sb._sessions = {"s1": fake1, "s2": fake2}
    sb._container = MagicMock()  # otherwise stop() is a no-op

    sb.stop()

    fake1.close.assert_called_once()
    fake2.close.assert_called_once()
    assert sb._sessions == {}


def test_sandbox_stop_stops_open_listeners() -> None:
    """Sandbox.stop() also stops every registered ReverseListener."""
    from unittest.mock import MagicMock

    sb = Sandbox.default()
    fake_listener = MagicMock()
    sb._listeners = {"L1": fake_listener}
    sb._container = MagicMock()

    sb.stop()

    fake_listener.stop.assert_called_once()
    assert sb._listeners == {}


def test_sandbox_stop_clears_relay_listeners() -> None:
    """Sandbox.stop() must call relay_listener.stop() for each registered listener."""
    from unittest.mock import MagicMock

    sb = Sandbox.default()
    relay = MagicMock()
    sb._relay_listeners = {"R1": relay}
    sb._container = MagicMock()

    sb.stop()

    relay.stop.assert_called_once()
    assert sb._relay_listeners == {}


# ---------- Network auto-bootstrap (regression: ops-net not found) ----------


def test_start_creates_ops_net_when_missing() -> None:
    """Sandbox.start() MUST create the ops-net bridge network when it
    doesn't exist yet. The original symptom (404 'network ops-net not
    found' on the very first engagement) came from docker/compose.yml
    documenting `docker network create ops-net  # one-time` as a manual
    setup step that nobody automated."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        client.networks.list.return_value = []  # no ops-net yet
        client.containers.run.return_value = _mock_container()

        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()

        client.networks.list.assert_called_once_with(names=["ops-net"])
        client.networks.create.assert_called_once()
        create_kwargs = client.networks.create.call_args
        assert create_kwargs.args[0] == "ops-net"
        # Bridge driver so it's a standard Docker NAT network.
        assert create_kwargs.kwargs.get("driver") == "bridge"


def test_start_does_not_recreate_existing_network() -> None:
    """When ops-net already exists, networks.create MUST NOT fire —
    re-creating an existing network logs a warning and is wasteful."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        # Non-empty list = network exists.
        client.networks.list.return_value = [MagicMock(name="existing-net")]
        client.containers.run.return_value = _mock_container()

        sb = Sandbox(image="kali:hellhound", network="ops-net")
        sb.start()

        client.networks.list.assert_called_once_with(names=["ops-net"])
        client.networks.create.assert_not_called()


def test_start_tolerates_concurrent_network_create_race() -> None:
    """If two engagements start simultaneously they both see an empty
    list and both call create — Docker rejects the second with an
    APIError. Swallow it so the second engagement doesn't crash."""
    from docker.errors import APIError

    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_docker:
        client = MagicMock()
        mock_docker.return_value = client
        client.networks.list.return_value = []  # we thought no net yet
        # ... but another caller created it between our list and create:
        client.networks.create.side_effect = APIError(
            "409 Conflict: network with name ops-net already exists"
        )
        client.containers.run.return_value = _mock_container()

        sb = Sandbox(image="kali:hellhound", network="ops-net")
        # MUST NOT raise — the network now exists, that's what we wanted.
        sb.start()

        client.containers.run.assert_called_once()
