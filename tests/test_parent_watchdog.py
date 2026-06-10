"""Tests for the parent-process watchdog used by the Tauri desktop sidecar."""
import os
import subprocess
import sys
import time

import pytest

from hellhound.parent_watchdog import (
    PARENT_PID_ENV,
    maybe_start_from_env,
    parent_alive,
)


def test_parent_alive_true_for_self() -> None:
    assert parent_alive(os.getpid()) is True


def test_parent_alive_false_for_unused_pid() -> None:
    # 2**31-1 is far above any real PID — guaranteed not running.
    assert parent_alive(2**31 - 1) is False


def test_maybe_start_returns_none_when_env_unset(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv(PARENT_PID_ENV, raising=False)
    assert maybe_start_from_env() is None


def test_maybe_start_returns_none_for_non_numeric_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(PARENT_PID_ENV, "not-a-pid")
    assert maybe_start_from_env() is None


def test_maybe_start_spawns_daemon_thread_when_env_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(PARENT_PID_ENV, str(os.getpid()))
    thread = maybe_start_from_env()
    assert thread is not None
    assert thread.daemon is True


def test_watchdog_exits_process_when_parent_dies() -> None:
    """End to end: a child running the watchdog must exit on its own once
    the PID it watches is gone."""
    # A throwaway 'parent' process the watchdog will track.
    parent = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        watcher = subprocess.Popen(
            [
                sys.executable,
                "-c",
                "import time;"
                "from hellhound.parent_watchdog import start_parent_watchdog;"
                f"start_parent_watchdog({parent.pid}, poll_seconds=0.1);"
                "time.sleep(30)",
            ]
        )
        try:
            time.sleep(1.0)
            assert watcher.poll() is None, "watcher exited before parent died"
            parent.terminate()
            parent.wait(timeout=5)
            # The watchdog polls every 0.1s — it should exit promptly.
            watcher.wait(timeout=5)
            assert watcher.returncode == 0
        finally:
            if watcher.poll() is None:
                watcher.kill()
    finally:
        if parent.poll() is None:
            parent.kill()
