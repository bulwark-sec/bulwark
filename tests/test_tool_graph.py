"""Tests for the offensive-graph LLM tools (graph_summary / graph_add) — G3."""
from pathlib import Path

from hellhound.agent.tool_dispatch import dispatch_tool
from hellhound.agent.tool_schemas import tool_schemas
from hellhound.graph.overlay import overlay_path_for, read_overlay
from hellhound.vault import Vault


def _vault_with_finding(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "eng" / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True, exist_ok=True)
    (vault_root / "findings" / "F-001.md").write_text(
        "---\nid: F-001\ntitle: SSRF\nhost: api.acme.com\nport: 443\ncvss: 7.5\nstatus: confirmed\n---\n"
    )
    return Vault(vault_root)


def test_graph_tools_are_published_to_the_llm() -> None:
    names = {s.name for s in tool_schemas()}
    assert {"graph_summary", "graph_add"} <= names


def test_graph_summary_lists_node_ids(tmp_path: Path) -> None:
    vault = _vault_with_finding(tmp_path)
    content, is_error = dispatch_tool(
        "graph_summary", {}, vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "find:F-001" in content
    assert "Findings" in content


def test_graph_add_hypothesis_appends_overlay(tmp_path: Path) -> None:
    vault = _vault_with_finding(tmp_path)
    content, is_error = dispatch_tool(
        "graph_add",
        {"kind": "hypothesis", "label": "SSRF → cloud metadata", "attach_to": "find:F-001"},
        vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "hyp:1" in content
    entries = read_overlay(overlay_path_for(vault.root))
    ops = [e["op"] for e in entries]
    assert ops == ["add_node", "add_edge"]  # node + the attach edge
    assert entries[1]["edge"]["from"] == "find:F-001"
    assert entries[1]["edge"]["to"] == "hyp:1"


def test_graph_add_path_requires_known_nodes(tmp_path: Path) -> None:
    vault = _vault_with_finding(tmp_path)
    content, is_error = dispatch_tool(
        "graph_add",
        {"kind": "path", "from": "find:F-001", "to": "host:ghost"},
        vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is True
    assert "unknown node id" in content
    # Nothing was written for the rejected path.
    assert read_overlay(overlay_path_for(vault.root)) == []


def test_graph_add_path_between_known_nodes(tmp_path: Path) -> None:
    vault = _vault_with_finding(tmp_path)
    # First author a hypothesis, then draw a path to it.
    dispatch_tool(
        "graph_add", {"kind": "hypothesis", "label": "pivot"},
        vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    content, is_error = dispatch_tool(
        "graph_add", {"kind": "path", "from": "find:F-001", "to": "hyp:1", "note": "if SSRF"},
        vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    assert is_error is False
    assert "attack path" in content
    entries = read_overlay(overlay_path_for(vault.root))
    path_edges = [e for e in entries if e["op"] == "add_edge" and e["edge"]["kind"] == "path"]
    assert path_edges and path_edges[0]["edge"]["note"] == "if SSRF"


def test_graph_summary_reflects_authored_overlay(tmp_path: Path) -> None:
    vault = _vault_with_finding(tmp_path)
    dispatch_tool(
        "graph_add", {"kind": "hypothesis", "label": "metadata exfil"},
        vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    content, _ = dispatch_tool(
        "graph_summary", {}, vault=vault, sandbox=None, scope_guard=None, audit=None,
    )
    assert "hyp:1" in content
    assert "metadata exfil" in content
