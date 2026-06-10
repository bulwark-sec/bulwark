"""Defensive payload_gen import — the WSL /mnt/c FS glitch that erases
postex/payload_gen.py from the working tree must NOT crash the app at boot.

We test the resolver branch logic directly (no need to delete the real file):
healthy import is transparent, a missing payload_gen yields a raising stub +
actionable message, and an *unrelated* ModuleNotFoundError still propagates.
"""
import pytest

from hellhound import postex
from hellhound.postex import (
    POSTEX_INTEGRITY_ERROR,
    PostexIntegrityError,
    _resolve_payload_gen,
    check_postex_integrity,
    generate_payload,
)


def test_healthy_import_is_transparent() -> None:
    """A loader that succeeds is returned verbatim, with no integrity error."""
    marker = lambda **_kw: "PAYLOAD"  # noqa: E731 - tiny stand-in callable
    fn, err = _resolve_payload_gen(lambda: marker)
    assert fn is marker
    assert err is None


def test_missing_payload_gen_yields_raising_stub() -> None:
    """When payload_gen.py has vanished, the resolver returns a stub that raises
    a clear PostexIntegrityError on use, plus an actionable diagnostic."""
    def _loader() -> object:
        raise ModuleNotFoundError(
            "No module named 'hellhound.postex.payload_gen'",
            name="hellhound.postex.payload_gen",
        )

    fn, err = _resolve_payload_gen(_loader)  # type: ignore[arg-type]
    assert err is not None
    # Operator-actionable: names the file and the exact restore command.
    assert "payload_gen" in err
    assert "git restore" in err
    # The stub raises loudly (never silently degrades) when actually called.
    with pytest.raises(PostexIntegrityError) as excinfo:
        fn(kind="reverse", shell="bash", lhost="10.0.0.1", lport=4444)
    assert "git restore" in str(excinfo.value)


def test_unrelated_module_not_found_propagates() -> None:
    """A ModuleNotFoundError for some *other* dependency is a real bug — it must
    NOT be swallowed and mislabelled as the payload_gen FS glitch."""
    def _loader() -> object:
        raise ModuleNotFoundError("No module named 'totally_unrelated'", name="totally_unrelated")

    with pytest.raises(ModuleNotFoundError, match="totally_unrelated"):
        _resolve_payload_gen(_loader)  # type: ignore[arg-type]


def test_canonical_tree_is_healthy() -> None:
    """In a clean checkout the guard is fully transparent: the real function is
    exported and the integrity probe reports no problem."""
    assert POSTEX_INTEGRITY_ERROR is None
    assert check_postex_integrity() is None
    assert callable(generate_payload)
    # The package re-exports the integrity surface for callers/boot.
    assert hasattr(postex, "PostexIntegrityError")
    assert hasattr(postex, "check_postex_integrity")
