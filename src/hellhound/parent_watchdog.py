"""Exit this process when a designated parent process dies.

The Tauri desktop shell spawns the backend as a sidecar and passes its own
PID via the ``BULWARK_PARENT_PID`` environment variable. A PyInstaller
one-file binary runs as two processes (bootloader + worker); killing the
sidecar handle only reaps the bootloader, so the worker must shut itself
down once the shell is gone — otherwise it orphans and holds the port,
breaking the next launch.

An environment variable (not a CLI flag) is used so `bulwark run` keeps
its three-flag surface intact (AGENTS.md rule 7).
"""
import os
import sys
import threading
import time

PARENT_PID_ENV = "BULWARK_PARENT_PID"


if sys.platform == "win32":
    import ctypes
    from ctypes import wintypes

    _STILL_ACTIVE = 259
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    def parent_alive(pid: int) -> bool:
        """Return whether process ``pid`` is still running (Windows).

        ``os.kill(pid, 0)`` raises WinError 87 on Windows, so query the
        process handle through the Win32 API instead: a NULL handle means
        gone; otherwise the process is alive unless it has a real exit code.
        """
        handle = ctypes.windll.kernel32.OpenProcess(
            _PROCESS_QUERY_LIMITED_INFORMATION, False, pid,
        )
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            ok = ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            if not ok:
                return True  # couldn't query — assume alive (conservative)
            return code.value == _STILL_ACTIVE
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)

else:

    def parent_alive(pid: int) -> bool:
        """Return whether process ``pid`` is still running (POSIX)."""
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True  # exists, just not signalable by us
        return True


def start_parent_watchdog(
    pid: int, *, poll_seconds: float = 2.0
) -> threading.Thread:
    """Spawn a daemon thread that hard-exits this process once ``pid`` dies.

    ``os._exit`` is used deliberately: a watchdog firing means the desktop
    shell is already gone, so a graceful shutdown (which could block on the
    agent loop) is neither possible nor wanted.
    """

    def _watch() -> None:
        while parent_alive(pid):
            time.sleep(poll_seconds)
        os._exit(0)

    thread = threading.Thread(
        target=_watch, daemon=True, name="parent-watchdog"
    )
    thread.start()
    return thread


def maybe_start_from_env() -> threading.Thread | None:
    """Start the watchdog iff ``BULWARK_PARENT_PID`` holds a valid PID."""
    raw = os.environ.get(PARENT_PID_ENV, "").strip()
    if not raw.isdigit():
        return None
    return start_parent_watchdog(int(raw))
