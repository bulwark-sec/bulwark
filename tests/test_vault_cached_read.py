"""Vault caches note contents by (path, mtime) so vault_summary / recall
don't re-read every file on every call. Invalidates on mtime change."""

import os
import time
from pathlib import Path

from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    return Vault(vault_root)


def test_cached_read_returns_file_content(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    (vault.root / "notes" / "a.md").write_text("hello")
    assert vault.cached_read_text("notes/a.md") == "hello"


def test_cached_read_hits_cache_on_second_call(tmp_path: Path) -> None:
    """Second read of an unmodified file must come from cache — verifiable
    by mutating the on-disk content WITHOUT touching mtime."""
    vault = _make_vault(tmp_path)
    target = vault.root / "notes" / "a.md"
    target.write_text("hello")
    first = vault.cached_read_text("notes/a.md")
    assert first == "hello"

    # Mutate content but force the same mtime as before — cache must
    # return the stale value because the contract is "trust mtime".
    mtime = target.stat().st_mtime
    target.write_bytes(b"REPLACED-WITHOUT-MTIME-CHANGE")
    import os
    os.utime(target, (mtime, mtime))

    second = vault.cached_read_text("notes/a.md")
    assert second == "hello", "cache did not return the cached value"


def test_cached_read_invalidates_on_mtime_change(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    target = vault.root / "notes" / "a.md"
    target.write_text("v1")
    assert vault.cached_read_text("notes/a.md") == "v1"

    time.sleep(0.02)  # ensure mtime tick on fast filesystems
    target.write_text("v2")
    assert vault.cached_read_text("notes/a.md") == "v2"


def test_cached_read_after_write_note_returns_fresh(tmp_path: Path) -> None:
    """write_note bumps mtime → next cached_read sees the new content."""
    from hellhound.vault.schema import Host, serialize_note
    vault = _make_vault(tmp_path)
    h1 = Host(hostname="h.htb", ip="10.0.0.1", alive=True)
    vault.write_note("hosts/h.md", h1, serialize_note(h1, "v1"))
    first = vault.cached_read_text("hosts/h.md")
    assert "v1" in first

    time.sleep(0.02)
    h2 = Host(hostname="h.htb", ip="10.0.0.1", alive=False)
    vault.write_note("hosts/h.md", h2, serialize_note(h2, "v2"))
    second = vault.cached_read_text("hosts/h.md")
    assert "v2" in second


def test_cached_read_missing_file_raises_filenotfound(tmp_path: Path) -> None:
    vault = _make_vault(tmp_path)
    try:
        vault.cached_read_text("notes/does_not_exist.md")
    except FileNotFoundError:
        return
    raise AssertionError("expected FileNotFoundError")


def test_read_note_uses_cache(tmp_path: Path) -> None:
    """The high-level read_note must benefit from the cache — that's the
    point of adding the cache at all."""
    from hellhound.vault.schema import Host, serialize_note
    vault = _make_vault(tmp_path)
    h = Host(hostname="h.htb", ip="10.0.0.1", alive=True)
    vault.write_note("hosts/h.md", h, serialize_note(h, "body"))

    # First read populates cache
    meta1, _ = vault.read_note("hosts/h.md", Host)
    # Mutate disk silently (same mtime) → cached value should win
    target = vault.root / "hosts" / "h.md"
    mtime = target.stat().st_mtime
    target.write_text("---\nhostname: changed\nip: 9.9.9.9\nalive: true\n---\n")
    import os
    os.utime(target, (mtime, mtime))

    meta2, _ = vault.read_note("hosts/h.md", Host)
    assert meta2.hostname == meta1.hostname


def test_write_note_refreshes_cache_when_mtime_does_not_tick(tmp_path: Path) -> None:
    """Regression: a read-after-write must see the new content even when the
    filesystem reuses the same mtime for consecutive writes (observed on
    WSL2 ext4, where rapid writes share an st_mtime). write_note owns the
    bytes it just wrote, so it must refresh the read cache directly instead
    of relying on an mtime tick. We pin the mtime across the second write to
    reproduce the coarse-granularity filesystem deterministically."""
    from hellhound.vault.schema import Host, serialize_note
    vault = _make_vault(tmp_path)
    h1 = Host(hostname="h.htb", ip="10.0.0.1", alive=True)
    vault.write_note("hosts/h.md", h1, serialize_note(h1, "v1"))
    assert "v1" in vault.cached_read_text("hosts/h.md")  # populate cache

    target = vault.root / "hosts" / "h.md"
    pinned = target.stat().st_mtime
    h2 = Host(hostname="h.htb", ip="10.0.0.1", alive=False)
    vault.write_note("hosts/h.md", h2, serialize_note(h2, "v2"))
    os.utime(target, (pinned, pinned))  # simulate a filesystem with no mtime tick

    assert "v2" in vault.cached_read_text("hosts/h.md"), (
        "write_note must refresh the cache even when mtime doesn't move"
    )
