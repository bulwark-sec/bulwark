"""EngagementMemory — SQLite structured memory + the credential-vs-service matrix."""
from pathlib import Path

import pytest

from hellhound.vault.memory import EngagementMemory, EngagementMemoryError


def _mem(tmp_path: Path) -> EngagementMemory:
    return EngagementMemory(tmp_path / "engagement.db")


def test_write_host_returns_id_and_persists(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    hid = m.write("hosts", {"ip": "10.10.10.5", "hostname": "dc01", "os": "win"})
    assert hid > 0
    rows = m.query("SELECT ip, hostname FROM hosts")
    assert rows == [{"ip": "10.10.10.5", "hostname": "dc01"}]


def test_write_host_upserts_on_ip(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    a = m.write("hosts", {"ip": "10.10.10.5"})
    b = m.write("hosts", {"ip": "10.10.10.5", "os": "linux"})  # same ip → upsert
    assert a == b
    assert m.query("SELECT COUNT(*) AS n FROM hosts")[0]["n"] == 1
    assert m.query("SELECT os FROM hosts")[0]["os"] == "linux"


def test_write_service_resolves_host_ip(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    sid = m.write("services", {"host_ip": "10.10.10.5", "port": 445, "service": "smb"})
    assert sid > 0
    # the host was auto-created
    assert m.query("SELECT ip FROM hosts")[0]["ip"] == "10.10.10.5"
    # re-writing the same service upserts (same id, no dup)
    sid2 = m.write("services", {"host_ip": "10.10.10.5", "port": 445, "service": "microsoft-ds"})
    assert sid == sid2
    assert m.query("SELECT COUNT(*) AS n FROM services")[0]["n"] == 1


def test_write_rejects_unknown_table(tmp_path: Path) -> None:
    with pytest.raises(EngagementMemoryError, match="unknown table"):
        _mem(tmp_path).write("robots", {"x": 1})


def test_write_rejects_unknown_column(tmp_path: Path) -> None:
    with pytest.raises(EngagementMemoryError, match="unknown column"):
        _mem(tmp_path).write("hosts", {"ip": "1.2.3.4", "porst": 80})  # typo


def test_untested_pairs_then_mark_tried_drops_it(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    cid = m.write("credentials", {"username": "scott", "secret": "Diamond1", "kind": "password"})
    s_ssh = m.write("services", {"host_ip": "10.129.1.1", "port": 22, "service": "ssh"})
    s_smb = m.write("services", {"host_ip": "10.129.1.1", "port": 445, "service": "smb"})

    pairs = m.untested_pairs()
    assert {(p["credential_id"], p["service_id"]) for p in pairs} == {(cid, s_ssh), (cid, s_smb)}

    m.mark_tried(cid, s_ssh, "failed")
    pairs2 = m.untested_pairs()
    assert {(p["credential_id"], p["service_id"]) for p in pairs2} == {(cid, s_smb)}


def test_query_rejects_non_select(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    for bad in (
        "DELETE FROM hosts",
        "INSERT INTO hosts (ip) VALUES ('x')",
        "SELECT 1; DROP TABLE hosts",  # stacking
        "PRAGMA table_info(hosts)",
        "UPDATE hosts SET ip='x'",
    ):
        with pytest.raises(EngagementMemoryError):
            m.query(bad)


def test_query_allows_select_and_cte(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    m.write("hosts", {"ip": "10.0.0.1"})
    assert m.query("SELECT ip FROM hosts")[0]["ip"] == "10.0.0.1"
    cte = m.query("WITH h AS (SELECT ip FROM hosts) SELECT COUNT(*) AS n FROM h")
    assert cte[0]["n"] == 1


def test_open_hypotheses(tmp_path: Path) -> None:
    m = _mem(tmp_path)
    m.write("hypotheses", {"description": "SMB null session → creds"})
    m.write("hypotheses", {"description": "old one", "status": "ruled-out"})
    open_h = m.open_hypotheses()
    assert len(open_h) == 1
    assert open_h[0]["description"] == "SMB null session → creds"
