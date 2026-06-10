"""next_finding_id must atomically reserve the ID so two concurrent
callers can't both get 'F-005' and overwrite each other on write_note."""

import threading
from pathlib import Path

from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    (vault_root / "findings").mkdir(parents=True)
    return Vault(vault_root)


def test_concurrent_calls_return_distinct_ids(tmp_path: Path) -> None:
    """Hammer next_finding_id from N threads; every result must be unique."""
    vault = _make_vault(tmp_path)
    ids: list[str] = []
    lock = threading.Lock()

    def worker() -> None:
        fid = vault.next_finding_id()
        with lock:
            ids.append(fid)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(ids) == 20
    assert len(set(ids)) == 20, f"duplicates in {sorted(ids)}"


def test_sequential_calls_still_increment(tmp_path: Path) -> None:
    """Atomicity must not break the basic increment contract."""
    vault = _make_vault(tmp_path)
    a = vault.next_finding_id()
    b = vault.next_finding_id()
    c = vault.next_finding_id()
    assert a == "F-001"
    assert b == "F-002"
    assert c == "F-003"


def test_picks_up_after_existing_findings(tmp_path: Path) -> None:
    """Pre-existing F-005-foo.md must push the next ID to F-006."""
    vault = _make_vault(tmp_path)
    (vault.root / "findings" / "F-005-seed.md").write_text("---\nid: F-005\n---\n")
    fid = vault.next_finding_id()
    assert fid == "F-006"
