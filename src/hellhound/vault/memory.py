"""EngagementMemory — machine-queryable structured memory (SQLite).

The markdown vault stays the human-readable / report layer. This is the layer a
query can reason over: "which services has credential X NOT been tried against?",
"hosts on 10.10.x with 445 open", "open hypotheses". One ``engagement.db`` file
per engagement, created lazily next to the vault.

Tables: hosts, services, credentials, credential_matrix (the credential-vs-service
test grid — the key Hard/AD-box unlock), hypotheses.

Concurrency: the AgentLoop runs in a worker thread while the manager thread may
read state. One connection (``check_same_thread=False``) + a single lock around
every operation keeps it correct without WAL gymnastics.
"""
import re
import sqlite3
import threading
from pathlib import Path
from typing import Any

# table -> columns the LLM/agent may write. Unknown columns are rejected with a
# guiding error (typos shouldn't silently no-op). `id` is auto, never written.
_WRITABLE_COLUMNS: dict[str, frozenset[str]] = {
    "hosts": frozenset({"ip", "hostname", "os", "status"}),
    "services": frozenset(
        {"host_id", "host_ip", "port", "protocol", "service", "version",
         "banner", "fingerprint"}
    ),
    "credentials": frozenset({"username", "secret", "kind", "source"}),
    "hypotheses": frozenset({"description", "status", "evidence"}),
}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS hosts (
    id       INTEGER PRIMARY KEY,
    ip       TEXT NOT NULL UNIQUE,
    hostname TEXT,
    os       TEXT,
    status   TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS services (
    id          INTEGER PRIMARY KEY,
    host_id     INTEGER NOT NULL REFERENCES hosts(id),
    port        INTEGER NOT NULL,
    protocol    TEXT NOT NULL DEFAULT 'tcp',
    service     TEXT,
    version     TEXT,
    banner      TEXT,
    fingerprint TEXT,
    UNIQUE(host_id, port, protocol)
);
CREATE TABLE IF NOT EXISTS credentials (
    id       INTEGER PRIMARY KEY,
    username TEXT,
    secret   TEXT,
    kind     TEXT,
    source   TEXT,
    UNIQUE(username, secret, kind)
);
CREATE TABLE IF NOT EXISTS credential_matrix (
    credential_id INTEGER NOT NULL REFERENCES credentials(id),
    service_id    INTEGER NOT NULL REFERENCES services(id),
    status        TEXT NOT NULL DEFAULT 'untested',
    tried_at      TEXT,
    PRIMARY KEY (credential_id, service_id)
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id          INTEGER PRIMARY KEY,
    description TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',
    evidence    TEXT
);
"""

# Read-only query guard: a single leading SELECT/WITH, no statement stacking, no
# schema/attach side-channels.
_SELECT_RE = re.compile(r"^\s*(select|with)\b", re.IGNORECASE)
_FORBIDDEN_RE = re.compile(
    r"\b(insert|update|delete|drop|alter|create|attach|detach|pragma|replace|"
    r"vacuum|reindex)\b",
    re.IGNORECASE,
)


class EngagementMemoryError(RuntimeError):
    """Raised on an invalid write (bad table/column) or a non-SELECT query."""


class EngagementMemory:
    """SQLite-backed structured memory for one engagement."""

    def __init__(self, db_path: str | Path):
        self._path = Path(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys=ON")
        with self._lock:
            self._conn.executescript(_SCHEMA)
            self._conn.commit()

    # --- writes -----------------------------------------------------------

    def write(self, table: str, data: dict[str, Any]) -> int:
        """Insert (or upsert on the natural key) a row; return its rowid.

        `services` accepts `host_ip` (resolved/created → host_id) for ergonomics.
        Unknown table/columns raise EngagementMemoryError with the allowed set (a typo
        must not silently vanish)."""
        if table not in _WRITABLE_COLUMNS:
            raise EngagementMemoryError(
                f"unknown table '{table}'. writable: {sorted(_WRITABLE_COLUMNS)}"
            )
        row = dict(data)
        if table == "services":
            if "host_ip" in row:
                host_ip = row.pop("host_ip")
                row["host_id"] = self.write("hosts", {"ip": host_ip})
            # Normalise the conflict-key default so upsert + id-resolve are exact.
            row.setdefault("protocol", "tcp")
        allowed = _WRITABLE_COLUMNS[table]
        bad = set(row) - allowed
        if bad:
            raise EngagementMemoryError(
                f"unknown column(s) {sorted(bad)} for '{table}'. "
                f"allowed: {sorted(allowed)}"
            )
        if not row:
            raise EngagementMemoryError(f"no columns to write for '{table}'")

        cols = list(row)
        placeholders = ", ".join("?" for _ in cols)
        collist = ", ".join(cols)
        conflict = _CONFLICT_KEY.get(table, "")
        sql = f"INSERT INTO {table} ({collist}) VALUES ({placeholders})"
        if conflict:
            # Upsert: on natural-key conflict, refresh the non-key columns.
            updates = ", ".join(f"{c}=excluded.{c}" for c in cols)
            sql += f" ON CONFLICT({conflict}) DO UPDATE SET {updates}"
        with self._lock:
            cur = self._conn.execute(sql, [row[c] for c in cols])
            self._conn.commit()
            rowid = cur.lastrowid
            # On a conflict-upsert, lastrowid may be 0/stale — re-resolve.
            if conflict and not rowid:
                rowid = self._resolve_id(table, row, conflict)
        return int(rowid or 0)

    def mark_tried(self, credential_id: int, service_id: int, status: str) -> None:
        """Record a credential-vs-service attempt (success/failed/untested)."""
        with self._lock:
            self._conn.execute(
                "INSERT INTO credential_matrix (credential_id, service_id, status,"
                " tried_at) VALUES (?, ?, ?, datetime('now')) "
                "ON CONFLICT(credential_id, service_id) DO UPDATE SET "
                "status=excluded.status, tried_at=excluded.tried_at",
                (credential_id, service_id, status),
            )
            self._conn.commit()

    # --- reads ------------------------------------------------------------

    def query(self, sql: str) -> list[dict[str, Any]]:
        """Run a read-only SELECT/WITH query; return rows as dicts.

        Enforces single-statement SELECT (or CTE) — no writes, no stacking, no
        PRAGMA/ATTACH. This is the agent-facing free-query surface."""
        stripped = sql.strip().rstrip(";")
        if ";" in stripped:
            raise EngagementMemoryError("only a single statement is allowed (no ';')")
        if not _SELECT_RE.match(stripped) or _FORBIDDEN_RE.search(stripped):
            raise EngagementMemoryError("only read-only SELECT/WITH queries are allowed")
        with self._lock:
            cur = self._conn.execute(stripped)
            return [dict(r) for r in cur.fetchall()]

    def untested_pairs(self) -> list[dict[str, Any]]:
        """Every (credential, service) NOT yet successfully/failed-tried — the
        agent's 'what should I try next' worklist. The Hard/AD-box unlock."""
        return self.query(
            "SELECT c.id AS credential_id, c.username, c.secret, c.kind, "
            "s.id AS service_id, h.ip AS host_ip, s.port, s.service "
            "FROM credentials c CROSS JOIN services s "
            "JOIN hosts h ON h.id = s.host_id "
            "LEFT JOIN credential_matrix m "
            "  ON m.credential_id = c.id AND m.service_id = s.id "
            "WHERE m.status IS NULL OR m.status = 'untested' "
            "ORDER BY c.id, s.id"
        )

    def open_hypotheses(self) -> list[dict[str, Any]]:
        return self.query("SELECT * FROM hypotheses WHERE status = 'open' ORDER BY id")

    # --- internals --------------------------------------------------------

    def _resolve_id(self, table: str, row: dict[str, Any], conflict: str) -> int:
        keys = [k.strip() for k in conflict.split(",")]
        where = " AND ".join(f"{k} IS ?" for k in keys)
        cur = self._conn.execute(
            f"SELECT id FROM {table} WHERE {where}", [row.get(k) for k in keys]
        )
        hit = cur.fetchone()
        return int(hit["id"]) if hit else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()


# Natural-key columns used for upsert per table.
_CONFLICT_KEY: dict[str, str] = {
    "hosts": "ip",
    "services": "host_id, port, protocol",
    "credentials": "username, secret, kind",
}
