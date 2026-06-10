"""Append-only JSONL audit log with hash-chained entries."""
import hashlib
import json
import threading
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag

from hellhound._locking import exclusive_lock
from hellhound.crypto import decrypt_bytes, encrypt_bytes, generate_key

GENESIS = "0" * 64

__all__ = ["GENESIS", "AuditLog", "ChainBroken", "EncryptedAuditLog", "generate_key"]


class ChainBroken(Exception):  # noqa: N818
    """Raised when audit log hash chain fails verification."""


def _hash_entry(entry: dict[str, Any]) -> str:
    """Stable hash of an entry (without its own `hash` field)."""
    payload = {k: v for k, v in entry.items() if k != "hash"}
    serial = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serial.encode()).hexdigest()


class AuditLog:
    """Append-only hash-chained JSONL log."""

    def __init__(self, path: Path):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Serializes the read-tail + write inside this process; the fcntl.flock
        # in append() serializes across processes. Together they keep the seq /
        # prev_hash chain intact under concurrent appends. (M3.)
        self._lock = threading.Lock()

    def _read_tail(self) -> tuple[int, str]:
        """Return (next_seq, last_hash). (0, GENESIS) if file empty or missing."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with self.path.open() as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return 0, GENESIS
        entry = json.loads(last)
        return entry["seq"] + 1, entry["hash"]

    def _encode_line(self, entry: dict[str, Any]) -> bytes:
        """Serialize one entry to its on-disk line (no trailing newline).
        Overridden by EncryptedAuditLog to emit ciphertext."""
        return json.dumps(entry, separators=(",", ":")).encode()

    def append(self, payload: dict[str, Any]) -> None:
        """Append a new entry with auto-assigned seq, ts, prev_hash, and hash.

        Authoritative chain fields (seq, ts, prev_hash, hash) ALWAYS win over
        any same-named keys in payload — caller cannot inject these.

        Atomic under concurrency: an in-process lock plus an exclusive
        fcntl.flock spanning the read-tail + write stop two callers (threads or
        processes) from grabbing the same seq and breaking the chain. (M3.)
        """
        with self._lock, self.path.open("ab") as f, exclusive_lock(f):
            seq, prev_hash = self._read_tail()
            entry: dict[str, Any] = {
                **payload,
                "seq": seq,
                "ts": datetime.now(tz=UTC).isoformat(),
                "prev_hash": prev_hash,
            }
            entry["hash"] = _hash_entry(entry)
            f.write(self._encode_line(entry) + b"\n")

    def iter_entries(self) -> Iterator[dict[str, Any]]:
        """Yield each entry as a dict. Raises FileNotFoundError if file missing.

        Symmetric with EncryptedAuditLog.iter_entries — ReportEngine and
        replay tooling can call this without isinstance branching.
        """
        if not self.path.exists():
            raise FileNotFoundError(f"audit log file does not exist: {self.path}")
        with self.path.open() as f:
            for line in f:
                if line.strip():
                    yield json.loads(line)

    def verify(self) -> None:
        """Walk the file and re-derive each hash. Raise ChainBroken on mismatch."""
        if not self.path.exists():
            raise ChainBroken(f"audit log file does not exist: {self.path}")
        prev_hash = GENESIS
        for expected_seq, entry in enumerate(self.iter_entries()):
            if entry["seq"] != expected_seq:
                raise ChainBroken(f"seq mismatch at {entry['seq']}")
            if entry["prev_hash"] != prev_hash:
                raise ChainBroken(f"prev_hash mismatch at seq {entry['seq']}")
            if _hash_entry(entry) != entry["hash"]:
                raise ChainBroken(f"payload tampered at seq {entry['seq']}")
            prev_hash = entry["hash"]


class EncryptedAuditLog(AuditLog):
    """Hash-chained log with AES-GCM encryption per entry.

    Each line on disk is `base64(nonce_12 || ciphertext_with_tag)`.
    Hash chain is computed over plaintext entries (same as AuditLog).
    """

    def __init__(self, path: Path, key: bytes):
        super().__init__(path)
        self._key = key

    def _encrypt(self, plaintext: bytes) -> bytes:
        return encrypt_bytes(self._key, plaintext)

    def _decrypt(self, encoded: bytes) -> bytes:
        return decrypt_bytes(self._key, encoded)

    def _read_tail(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last_pt: bytes | None = None
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    last_pt = self._decrypt(line.strip())
        if last_pt is None:
            return 0, GENESIS
        entry = json.loads(last_pt)
        return entry["seq"] + 1, entry["hash"]

    def _encode_line(self, entry: dict[str, Any]) -> bytes:
        """Emit the entry as `base64(nonce || ciphertext)`. The locked,
        chain-assigning append() is inherited from AuditLog (M3)."""
        plaintext = json.dumps(entry, separators=(",", ":")).encode()
        return self._encrypt(plaintext)

    def iter_entries(self) -> Iterator[dict[str, Any]]:
        with self.path.open("rb") as f:
            for line in f:
                if line.strip():
                    yield json.loads(self._decrypt(line.strip()))

    def verify(self) -> None:
        if not self.path.exists():
            raise ChainBroken(f"audit log file does not exist: {self.path}")
        prev_hash = GENESIS
        try:
            for expected_seq, entry in enumerate(self.iter_entries()):
                if entry["seq"] != expected_seq:
                    raise ChainBroken(f"seq mismatch at {entry['seq']}")
                if entry["prev_hash"] != prev_hash:
                    raise ChainBroken(f"prev_hash mismatch at seq {entry['seq']}")
                if _hash_entry(entry) != entry["hash"]:
                    raise ChainBroken(f"payload tampered at seq {entry['seq']}")
                prev_hash = entry["hash"]
        except InvalidTag as e:
            raise ChainBroken("decryption failed: wrong key or corrupted ciphertext") from e
