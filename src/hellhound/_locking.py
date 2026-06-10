"""Cross-platform advisory file lock for the append-only stores.

The audit log, the lessons JSONL, and the graph overlay each take an
exclusive lock around their append so two writers (parallel runs, or the
agent and the operator writing the overlay at once) can't interleave
bytes on disk.

POSIX uses ``fcntl.flock``. Windows has no ``fcntl``; the desktop build is
single-process, so each caller's in-process ``threading.Lock`` already
serialises its own writers and the cross-process file lock degrades to a
best-effort no-op there. (A native ``msvcrt.locking`` lock is intentionally
not used — its byte-range semantics on append handles are fiddly and would
add risk for a case the desktop app doesn't hit.)
"""
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import IO, Any

if sys.platform == "win32":

    @contextmanager
    def exclusive_lock(f: IO[Any]) -> Iterator[None]:
        # No fcntl on Windows; see module docstring. The `f` arg is kept for
        # signature parity with the POSIX implementation.
        yield

else:
    import fcntl

    @contextmanager
    def exclusive_lock(f: IO[Any]) -> Iterator[None]:
        fcntl.flock(f.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
