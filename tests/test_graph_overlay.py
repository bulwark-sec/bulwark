"""Tests for the append-only offensive-graph overlay (G3)."""
from pathlib import Path
from typing import Any

from hellhound.graph.overlay import (
    add_edge_entry,
    add_node_entry,
    append_overlay,
    fold_overlay,
    next_hypothesis_id,
    overlay_path_for,
    read_overlay,
    remove_edge_entry,
    remove_node_entry,
)


def test_overlay_path_is_engagement_root(tmp_path: Path) -> None:
    vault_root = tmp_path / "eng" / "vault"
    assert overlay_path_for(vault_root) == tmp_path / "eng" / "graph.jsonl"


def test_read_missing_overlay_is_empty(tmp_path: Path) -> None:
    assert read_overlay(tmp_path / "graph.jsonl") == []


def test_append_then_read_round_trips(tmp_path: Path) -> None:
    path = tmp_path / "graph.jsonl"
    append_overlay(path, add_node_entry(node_id="hyp:1", label="SSRF → metadata", ts=1.0))
    append_overlay(path, add_edge_entry(src="find:F-001", dst="hyp:1", ts=2.0))
    entries = read_overlay(path)
    assert [e["op"] for e in entries] == ["add_node", "add_edge"]
    assert entries[0]["node"]["label"] == "SSRF → metadata"
    assert entries[1]["edge"]["from"] == "find:F-001"


def test_corrupt_line_is_skipped_with_warning(tmp_path: Path) -> None:
    path = tmp_path / "graph.jsonl"
    append_overlay(path, add_node_entry(node_id="hyp:1", label="ok", ts=1.0))
    with path.open("a", encoding="utf-8") as f:
        f.write("{not json\n")
    import pytest
    with pytest.warns(UserWarning):
        entries = read_overlay(path)
    assert len(entries) == 1  # the good line survives


def test_next_hypothesis_id_increments(tmp_path: Path) -> None:
    assert next_hypothesis_id([]) == "hyp:1"
    entries = [
        add_node_entry(node_id="hyp:1", label="a", ts=1.0),
        add_node_entry(node_id="hyp:2", label="b", ts=2.0),
    ]
    assert next_hypothesis_id(entries) == "hyp:3"


def test_fold_adds_overlay_nodes_and_edges() -> None:
    base = {
        "nodes": [{"id": "find:F-001", "kind": "finding", "label": "F-001"}],
        "edges": [],
        "stats": {},
    }
    entries = [
        add_node_entry(node_id="hyp:1", label="SSRF chain", note="pivot via 169.254", ts=1.0),
        add_edge_entry(src="find:F-001", dst="hyp:1", kind="path", note="if SSRF", ts=2.0),
    ]
    folded = fold_overlay(base, entries)
    by_id = {n["id"]: n for n in folded["nodes"]}
    assert by_id["hyp:1"]["overlay"] is True
    assert by_id["hyp:1"]["kind"] == "hypothesis"
    assert any(e.get("overlay") and e["kind"] == "path" for e in folded["edges"])
    assert folded["stats"]["overlay_nodes"] == 1
    assert folded["stats"]["overlay_edges"] == 1


def test_remove_node_drops_authored_node_and_incident_edges() -> None:
    base = {
        "nodes": [{"id": "find:F-001", "kind": "finding", "label": "F-001"}],
        "edges": [],
        "stats": {},
    }
    entries = [
        add_node_entry(node_id="hyp:1", label="SSRF", ts=1.0),
        add_edge_entry(src="find:F-001", dst="hyp:1", kind="path", ts=2.0),
        remove_node_entry(node_id="hyp:1", ts=3.0),
    ]
    folded = fold_overlay(base, entries)
    ids = {n["id"] for n in folded["nodes"]}
    assert "hyp:1" not in ids
    assert folded["edges"] == []  # the incident path edge went with it
    assert folded["stats"]["overlay_nodes"] == 0


def test_remove_node_cannot_delete_vault_derived_node() -> None:
    base = {
        "nodes": [{"id": "find:F-001", "kind": "finding", "label": "F-001"}],
        "edges": [],
        "stats": {},
    }
    # A tombstone for a derived id is ignored — vault truth is never deleted.
    folded = fold_overlay(base, [remove_node_entry(node_id="find:F-001", ts=1.0)])
    assert {n["id"] for n in folded["nodes"]} == {"find:F-001"}


def test_remove_edge_drops_one_authored_edge() -> None:
    base: dict[str, Any] = {"nodes": [], "edges": [], "stats": {}}
    entries = [
        add_edge_entry(src="a", dst="b", kind="path", ts=1.0),
        remove_edge_entry(src="a", dst="b", kind="path", ts=2.0),
    ]
    folded = fold_overlay(base, entries)
    assert folded["edges"] == []


def test_fold_ignores_node_id_already_in_base() -> None:
    base = {
        "nodes": [{"id": "find:F-001", "kind": "finding", "label": "F-001"}],
        "edges": [],
        "stats": {},
    }
    # An overlay that tries to redefine an existing id must not clobber it.
    entries = [add_node_entry(node_id="find:F-001", label="hijack", ts=1.0)]
    folded = fold_overlay(base, entries)
    finds = [n for n in folded["nodes"] if n["id"] == "find:F-001"]
    assert len(finds) == 1
    assert finds[0]["kind"] == "finding"  # original, not the overlay's
