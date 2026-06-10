"""PyInstaller entry point — the frozen BULWARK binary.

Delegates straight to the normal CLI so the frozen binary behaves exactly
like `bulwark` installed from the wheel (`run`, `bench`, `commit-lessons`).
The Tauri desktop shell spawns this binary as a sidecar with
`run --no-browser` and points its webview at the local server.
"""

import multiprocessing
import os
import sys
from pathlib import Path

from hellhound.cli import main


def _redirect_frozen_streams() -> None:
    """Give the frozen, GUI-spawned process usable stdout/stderr.

    The Tauri shell spawns the sidecar with no attached console
    (CREATE_NO_WINDOW on Windows), so the inherited stdout/stderr handles
    are invalid. uvicorn writes an access-log line to stderr on every
    request; that write raises and turns each request into a 500 — seen as
    "internal server error" in the desktop window. Point both streams at a
    log file so the server runs cleanly and we keep a trace. Frozen build
    only; a normal `bulwark` run keeps its console.
    """
    if not getattr(sys, "frozen", False):
        return
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_DATA_HOME")
    log_dir = (Path(base) / "BULWARK") if base else (Path.home() / "BULWARK")
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        # Kept open for the whole process lifetime — it IS stdout/stderr now.
        stream = (log_dir / "backend.log").open(  # noqa: SIM115
            "a", buffering=1, encoding="utf-8", errors="replace",
        )
    except OSError:
        return
    sys.stdout = stream
    sys.stderr = stream


if __name__ == "__main__":
    # Required for frozen builds on platforms that spawn (not fork) — keeps
    # a re-exec of the binary from re-running main() instead of the child.
    multiprocessing.freeze_support()
    _redirect_frozen_streams()
    main()
