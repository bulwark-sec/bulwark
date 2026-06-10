"""Post-exploitation primitives — stateful shell sessions, reverse listeners,
payload generation, pivoting via SOCKS.

``payload_gen.py`` is periodically erased from the working tree by a known
filesystem glitch on the Windows-mounted (``/mnt/c``) checkout under WSL: the
file stays intact in git but vanishes from disk, so a fresh process used to
crash at import with a cryptic ``ModuleNotFoundError`` buried deep in the
import graph — and, because the import sits at app-boot time, it took down the
*whole* web app before any engagement could start.

We now import it defensively. If the module is missing the package still
imports cleanly: ``generate_payload`` becomes a stub that raises a clear,
actionable :class:`PostexIntegrityError` *if it is actually called*, and
:data:`POSTEX_INTEGRITY_ERROR` carries the diagnostic so the engagement boot
can alert the operator loudly (see ``engagement.build_engagement``). Recon /
enumeration keep working; only payload generation degrades. This is a loud,
non-silent degrade — never a silent skip.
"""
from collections.abc import Callable
from typing import Any

from hellhound.postex.pivot import Pivot
from hellhound.postex.reverse_listener import ReverseListener
from hellhound.postex.shell_session import ShellSession

# Module name that the FS glitch erases. Only a ModuleNotFoundError naming
# *this* module is treated as the glitch; anything else (a real broken import
# inside payload_gen.py) must propagate untouched.
_PAYLOAD_GEN_MODULE = "hellhound.postex.payload_gen"

_INTEGRITY_HINT = (
    "post-exploitation module 'payload_gen' is missing from the working tree. "
    "This is the known WSL /mnt/c filesystem glitch: the file is intact in git "
    "but has vanished from disk. Restore it with "
    "`git restore src/hellhound/postex/payload_gen.py` (or reinstall the "
    "package), then restart the engagement."
)


class PostexIntegrityError(RuntimeError):
    """A post-exploitation module is missing from the working tree.

    Raised (lazily, on use) when ``payload_gen.py`` cannot be imported — almost
    always the WSL ``/mnt/c`` glitch that deletes the file from disk while
    leaving it intact in git. Surfaces an actionable message instead of a raw
    ``ModuleNotFoundError``.
    """


def _resolve_payload_gen(
    loader: Callable[[], Callable[..., str]],
) -> tuple[Callable[..., str], str | None]:
    """Resolve ``generate_payload`` defensively.

    ``loader`` performs the real import. On success returns ``(fn, None)``. If
    the loader raises ``ModuleNotFoundError`` for the *payload_gen* module (the
    FS glitch), returns ``(stub, message)`` where ``stub`` raises
    :class:`PostexIntegrityError` if ever called. Any other failure — including
    a ModuleNotFoundError for some *other* dependency imported inside
    ``payload_gen.py`` — is a genuine bug and propagates untouched.

    Factored out of module top-level so the missing-file branch is unit-testable
    without having to delete the real file from disk.
    """
    try:
        return loader(), None
    except ModuleNotFoundError as exc:
        if exc.name != _PAYLOAD_GEN_MODULE:
            raise
        message = f"{_INTEGRITY_HINT} (import error: {exc})"

        def _stub(*_args: Any, **_kwargs: Any) -> str:
            raise PostexIntegrityError(message)

        return _stub, message


def _import_payload_gen() -> Callable[..., str]:
    from hellhound.postex.payload_gen import generate_payload as _gp

    return _gp


generate_payload, POSTEX_INTEGRITY_ERROR = _resolve_payload_gen(_import_payload_gen)


def check_postex_integrity() -> str | None:
    """Return a human-readable error if a post-ex module is missing, else None.

    Cheap, side-effect-free probe. The engagement boot calls this to emit a
    loud audit alert when the FS glitch has eaten ``payload_gen.py`` — without
    aborting the engagement (recon/enum are unaffected).
    """
    return POSTEX_INTEGRITY_ERROR


__all__ = [
    "POSTEX_INTEGRITY_ERROR",
    "Pivot",
    "PostexIntegrityError",
    "ReverseListener",
    "ShellSession",
    "check_postex_integrity",
    "generate_payload",
]
