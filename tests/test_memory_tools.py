"""memory_write / memory_query LLM tools — dispatch end-to-end via a real Vault
(its lazy .memory SQLite layer lives next to the vault)."""
from pathlib import Path

from hellhound.agent.tool_dispatch import dispatch_tool
from hellhound.agent.tool_schemas import tool_schemas
from hellhound.vault import Vault


def _vault(tmp_path: Path) -> Vault:
    root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (root / sub).mkdir(parents=True)
    return Vault(root)


def _call(name: str, args: dict, vault: Vault) -> tuple[str, bool]:
    return dispatch_tool(
        name, args, vault=vault, sandbox=None, scope_guard=None, audit=None
    )


def test_memory_tools_are_registered() -> None:
    names = {t.name for t in tool_schemas()}
    assert "memory_write" in names
    assert "memory_query" in names


def test_memory_write_then_query_roundtrip(tmp_path: Path) -> None:
    v = _vault(tmp_path)
    out, err = _call(
        "memory_write", {"table": "hosts", "data": {"ip": "10.0.0.1", "os": "linux"}}, v
    )
    assert not err and "id=" in out
    out2, err2 = _call("memory_query", {"sql": "SELECT ip, os FROM hosts"}, v)
    assert not err2
    assert "10.0.0.1" in out2 and "linux" in out2
    # the db landed next to the vault, in the engagement dir
    assert (tmp_path / "engagement.db").exists()


def test_memory_write_bad_table_is_error(tmp_path: Path) -> None:
    out, err = _call("memory_write", {"table": "robots", "data": {"x": 1}}, _vault(tmp_path))
    assert err and "rejected" in out


def test_memory_query_rejects_non_select(tmp_path: Path) -> None:
    out, err = _call("memory_query", {"sql": "DELETE FROM hosts"}, _vault(tmp_path))
    assert err and "rejected" in out
