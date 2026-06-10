"""Tests for AuditLog hash chain integrity."""
import json
from pathlib import Path

import pytest

from hellhound.audit.log import AuditLog, ChainBroken


def test_append_creates_file_with_genesis(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "session.start", "scope": "acme.com"})
    lines = p.read_text().strip().splitlines()
    assert len(lines) == 1
    entry = json.loads(lines[0])
    assert entry["event"] == "session.start"
    assert entry["seq"] == 0
    assert entry["prev_hash"] == "0" * 64
    assert len(entry["hash"]) == 64


def test_chain_links_entries(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "tool.call", "cmd": "subfinder -d acme.com"})
    log.append({"event": "tool.result", "exit_code": 0})
    log.append({"event": "session.end"})

    lines = [json.loads(line) for line in p.read_text().strip().splitlines()]
    assert lines[0]["seq"] == 0
    assert lines[1]["seq"] == 1
    assert lines[1]["prev_hash"] == lines[0]["hash"]
    assert lines[2]["prev_hash"] == lines[1]["hash"]


def test_verify_intact_chain_passes(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "a"})
    log.append({"event": "b"})
    log.append({"event": "c"})
    log.verify()  # no exception


def test_verify_tampered_chain_raises(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "a"})
    log.append({"event": "b"})
    # Tamper with line 0 payload
    lines = p.read_text().splitlines()
    parsed = json.loads(lines[0])
    parsed["event"] = "TAMPERED"
    lines[0] = json.dumps(parsed)
    p.write_text("\n".join(lines) + "\n")

    with pytest.raises(ChainBroken):
        AuditLog(p).verify()


def test_iter_entries_yields_each_line(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "a"})
    log.append({"event": "b", "cmd": "nmap acme.com"})
    log.append({"event": "c"})

    entries = list(AuditLog(p).iter_entries())
    assert len(entries) == 3
    assert [e["event"] for e in entries] == ["a", "b", "c"]
    assert entries[1]["cmd"] == "nmap acme.com"


def test_iter_entries_missing_file_raises(tmp_path: Path) -> None:
    p = tmp_path / "missing.jsonl"
    with pytest.raises(FileNotFoundError):
        list(AuditLog(p).iter_entries())


def test_resume_appends_continuing_chain(tmp_path: Path) -> None:
    p = tmp_path / "audit.jsonl"
    AuditLog(p).append({"event": "a"})
    # Simulate restart: new instance, same path
    log2 = AuditLog(p)
    log2.append({"event": "b"})
    lines = [json.loads(line) for line in p.read_text().strip().splitlines()]
    assert lines[1]["seq"] == 1
    assert lines[1]["prev_hash"] == lines[0]["hash"]


def test_caller_cannot_override_chain_fields(tmp_path: Path) -> None:
    """Regression: payload keys named seq/ts/prev_hash MUST NOT win over auto-set values."""
    p = tmp_path / "audit.jsonl"
    log = AuditLog(p)
    log.append({"event": "first"})
    # Caller tries to forge seq + prev_hash
    log.append({
        "event": "second",
        "seq": 9999,
        "prev_hash": "f" * 64,
        "hash": "deadbeef",
    })
    lines = [json.loads(line) for line in p.read_text().strip().splitlines()]
    assert lines[1]["seq"] == 1, "seq must remain auto-assigned"
    assert lines[1]["prev_hash"] == lines[0]["hash"], "prev_hash must link to actual previous"
    # The chain still verifies cleanly
    AuditLog(p).verify()


def test_verify_missing_file_raises_chainbroken(tmp_path: Path) -> None:
    """verify() on a non-existent file must raise ChainBroken, not FileNotFoundError."""
    p = tmp_path / "does-not-exist.jsonl"
    log = AuditLog(p)  # __init__ doesn't touch the file
    with pytest.raises(ChainBroken, match="does not exist"):
        log.verify()


def test_timestamp_is_iso_8601_utc(tmp_path: Path) -> None:
    """ts field must be ISO-8601 UTC string for compliance/audit tooling."""
    from datetime import datetime

    p = tmp_path / "audit.jsonl"
    AuditLog(p).append({"event": "x"})
    entry = json.loads(p.read_text().strip())
    # Must parse as ISO-8601 with UTC timezone
    parsed = datetime.fromisoformat(entry["ts"])
    assert parsed.tzinfo is not None
    assert entry["ts"].endswith("+00:00") or entry["ts"].endswith("Z")


def test_encrypted_log_roundtrip(tmp_path: Path) -> None:
    from hellhound.audit.log import EncryptedAuditLog, generate_key

    key = generate_key()
    p = tmp_path / "audit.enc.jsonl"
    log = EncryptedAuditLog(p, key=key)
    log.append({"event": "session.start"})
    log.append({"event": "tool.call", "cmd": "nmap acme.com"})

    # File on disk should NOT contain plaintext
    raw = p.read_bytes()
    assert b"nmap" not in raw
    assert b"session.start" not in raw

    # Decrypt via iter_entries()
    log2 = EncryptedAuditLog(p, key=key)
    entries = list(log2.iter_entries())
    assert len(entries) == 2
    assert entries[1]["cmd"] == "nmap acme.com"


def test_encrypted_log_wrong_key_fails(tmp_path: Path) -> None:
    from cryptography.exceptions import InvalidTag

    from hellhound.audit.log import EncryptedAuditLog, generate_key

    key = generate_key()
    other = generate_key()
    p = tmp_path / "audit.enc.jsonl"
    EncryptedAuditLog(p, key=key).append({"event": "x"})

    with pytest.raises(InvalidTag):
        list(EncryptedAuditLog(p, key=other).iter_entries())


def test_encrypted_log_verify_intact(tmp_path: Path) -> None:
    from hellhound.audit.log import EncryptedAuditLog, generate_key

    key = generate_key()
    p = tmp_path / "audit.enc.jsonl"
    log = EncryptedAuditLog(p, key=key)
    log.append({"event": "a"})
    log.append({"event": "b"})
    log.append({"event": "c"})
    log.verify()  # decrypts each line and re-derives hashes; no exception


def test_encrypted_log_verify_wrong_key_raises_chainbroken(tmp_path: Path) -> None:
    """verify() with wrong key must raise ChainBroken, not leak InvalidTag."""
    from hellhound.audit.log import EncryptedAuditLog, generate_key

    key = generate_key()
    other = generate_key()
    p = tmp_path / "audit.enc.jsonl"
    EncryptedAuditLog(p, key=key).append({"event": "x"})
    with pytest.raises(ChainBroken, match="decryption failed"):
        EncryptedAuditLog(p, key=other).verify()


def test_encrypted_log_caller_cannot_override_chain_fields(tmp_path: Path) -> None:
    """Same regression as plain AuditLog: caller cannot forge seq/prev_hash."""
    from hellhound.audit.log import EncryptedAuditLog, generate_key

    key = generate_key()
    p = tmp_path / "audit.enc.jsonl"
    log = EncryptedAuditLog(p, key=key)
    log.append({"event": "first"})
    log.append({
        "event": "second",
        "seq": 9999,
        "prev_hash": "f" * 64,
        "hash": "deadbeef",
    })
    entries = list(EncryptedAuditLog(p, key=key).iter_entries())
    assert entries[1]["seq"] == 1
    assert entries[1]["prev_hash"] == entries[0]["hash"]
    EncryptedAuditLog(p, key=key).verify()


# --- M3: append() must be atomic under concurrency -----------------------


def test_concurrent_appends_keep_chain_valid(tmp_path: Path) -> None:
    """M3 regression: append() does read-tail + write with no lock, so
    concurrent callers grabbed the same seq and broke the hash chain. Hammer
    it from many threads — the chain must still verify with unique, gapless
    sequence numbers."""
    import threading

    log = AuditLog(tmp_path / "audit.jsonl")
    n_threads, per_thread = 8, 25

    def worker(t: int) -> None:
        for i in range(per_thread):
            log.append({"event": "x", "t": t, "i": i})

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()

    log.verify()  # raises ChainBroken on duplicate seq / broken prev_hash
    seqs = [e["seq"] for e in log.iter_entries()]
    assert seqs == list(range(n_threads * per_thread))
