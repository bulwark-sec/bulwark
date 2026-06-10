"""Tests for the Docker preflight helper. Uses a mocked Docker SDK."""
from unittest.mock import MagicMock, patch

from docker.errors import DockerException

from hellhound.sandbox.docker_sandbox import DockerStatus, docker_status


def test_docker_status_ok_when_ping_succeeds() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = MagicMock()
        client.ping.return_value = True
        mock_from_env.return_value = client
        status = docker_status()
    assert isinstance(status, DockerStatus)
    assert status.ok is True
    assert status.reason == ""


def test_docker_status_not_installed_when_from_env_raises() -> None:
    with patch(
        "hellhound.sandbox.docker_sandbox.docker.from_env",
        side_effect=DockerException("no docker config / DOCKER_HOST unreachable"),
    ):
        status = docker_status()
    assert status.ok is False
    assert "install" in status.reason.lower()


def test_docker_status_daemon_down_when_ping_raises() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = MagicMock()
        client.ping.side_effect = DockerException("cannot connect to the docker daemon")
        mock_from_env.return_value = client
        status = docker_status()
    assert status.ok is False
    # Message must point at the daemon, not at installation.
    assert "running" in status.reason.lower() or "daemon" in status.reason.lower()


def test_docker_status_reason_empty_only_when_ok() -> None:
    """A not-ok status must always carry an actionable reason (no silent skip)."""
    with patch(
        "hellhound.sandbox.docker_sandbox.docker.from_env",
        side_effect=DockerException("boom"),
    ):
        status = docker_status()
    assert status.ok is False
    assert status.reason.strip() != ""
