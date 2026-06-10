"""Tests for Sandbox.ensure_image — auto-pull the Kali image if absent.

The Kali image is ~2.2 GB; a fresh machine must pull it on the first run
(no manual `docker build`) and the pull must stream progress so the UI can
render a bar. Uses a mocked Docker SDK — no real daemon or network.
"""
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from docker.errors import APIError

from hellhound.sandbox.docker_sandbox import Sandbox


def _client_with(image_present: bool, pull_events: list[Any] | None = None) -> MagicMock:
    client = MagicMock()
    client.images.list.return_value = [MagicMock()] if image_present else []
    client.api.pull.return_value = pull_events or []
    return client


def test_ensure_image_skips_pull_when_present() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = _client_with(image_present=True)
        mock_from_env.return_value = client
        sb = Sandbox(image="ghcr.io/bulwark-sec/bulwark-kali:kali-2026.05", network="ops-net")
        pulled = sb.ensure_image()
    assert pulled is False
    client.api.pull.assert_not_called()


def test_ensure_image_pulls_when_absent() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = _client_with(image_present=False, pull_events=[{"status": "Pulling"}])
        mock_from_env.return_value = client
        sb = Sandbox(image="ghcr.io/bulwark-sec/bulwark-kali:kali-2026.05", network="ops-net")
        pulled = sb.ensure_image()
    assert pulled is True
    client.api.pull.assert_called_once()
    kwargs = client.api.pull.call_args.kwargs
    args = client.api.pull.call_args.args
    # repo positional, tag split off the ref, streamed + decoded
    assert (args and args[0] == "ghcr.io/bulwark-sec/bulwark-kali") or kwargs.get(
        "repository"
    ) == "ghcr.io/bulwark-sec/bulwark-kali"
    assert kwargs["tag"] == "kali-2026.05"
    assert kwargs["stream"] is True
    assert kwargs["decode"] is True


def test_ensure_image_invokes_progress_callback_per_event() -> None:
    events = [
        {"status": "Pulling from bulwark-sec/bulwark-kali"},
        {"status": "Downloading", "progressDetail": {"current": 50, "total": 100}},
        {"status": "Download complete"},
    ]
    seen: list[dict[str, Any]] = []
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = _client_with(image_present=False, pull_events=events)
        mock_from_env.return_value = client
        sb = Sandbox(image="ghcr.io/bulwark-sec/bulwark-kali:kali-2026.05", network="ops-net")
        sb.ensure_image(on_progress=seen.append)
    assert seen == events


def test_ensure_image_pull_failure_raises_clear_error() -> None:
    """No silent skip — a failed pull must raise with the image in the message."""
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = MagicMock()
        client.images.list.return_value = []
        client.api.pull.side_effect = APIError("manifest unknown")
        mock_from_env.return_value = client
        sb = Sandbox(image="ghcr.io/bulwark-sec/bulwark-kali:kali-2026.05", network="ops-net")
        with pytest.raises(RuntimeError) as exc_info:
            sb.ensure_image()
    assert "ghcr.io/bulwark-sec/bulwark-kali:kali-2026.05" in str(exc_info.value)


def test_ensure_image_untagged_ref_defaults_to_latest() -> None:
    with patch("hellhound.sandbox.docker_sandbox.docker.from_env") as mock_from_env:
        client = _client_with(image_present=False, pull_events=[])
        mock_from_env.return_value = client
        sb = Sandbox(image="hellhound/kali", network="ops-net")
        sb.ensure_image()
    assert client.api.pull.call_args.kwargs["tag"] == "latest"
