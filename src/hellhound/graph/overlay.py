"""Append-only overlay store for the offensive graph (G3).

The overlay is one JSON object per line at the engagement root
(`graph.jsonl`), mirroring the lessons/audit append-only stores. Two
operations are recorded:

  {"op": "add_node", "node": {id, kind, label, note, author}, "ts": ...}
  {"op": "add_edge", "edge": {from, to, kind, note, author}, "ts": ...}

Both the agent (via the `graph_add` tool) and the operator (via the graph
API, G4) append here. `fold_overlay` replays the log onto the graph the
builder derives from the vault, so the read surface and the authored
surface render as one. Writes take an `fcntl.flock` so a concurrent agent
write and operator write don't interleave bytes; reads are unlocked and a
corrupted line is skipped with a warning (never blocks the engagement).
"""
import json
import re
import time
import warnings
from pathlib import Path
from typing import Any

from hellhound._locking import exclusive_lock

OVERLAY_FILENAME = "graph.jsonl"

# Hypothesis node ids are namespaced `hyp:<N>` so they never collide with
# the derived `host:` / `svc:` / `find:` / `cred:` ids.
_HYP_ID_RE = re.compile(r"^hyp:(\d+)$")


def overlay_path_for(vault_root: Path) -> Path:
    """Overlay path for a vault — lives at the engagement root (vault's parent).

    Keeping it beside the vault (not inside it) means the markdown globs that
    build the derived graph never pick it up as a note.
    """
    return vault_root.parent / OVERLAY_FILENAME


def read_overlay(path: Path) -> list[dict[str, Any]]:
    """Read every well-formed overlay entry. Missing file → empty list.

    Corrupt lines (bad JSON, not an object) are skipped with a UserWarning
    so a damaged overlay is visible but never blocks the read.
    """
    if not path.exists():
        return []
    entries: list[dict[str, Any]] = []
    with path.open(encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
            except json.JSONDecodeError as exc:
                warnings.warn(
                    f"skipping corrupted graph overlay at {path}:{lineno}: {exc}",
                    UserWarning,
                    stacklevel=2,
                )
                continue
            if isinstance(data, dict) and "op" in data:
                entries.append(data)
            else:
                warnings.warn(
                    f"skipping malformed graph overlay entry at {path}:{lineno}",
                    UserWarning,
                    stacklevel=2,
                )
    return entries


def append_overlay(path: Path, entry: dict[str, Any]) -> None:
    """Append one entry as a JSON line, serializing concurrent writers."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f, exclusive_lock(f):
        f.write(json.dumps(entry) + "\n")
        f.flush()


def next_hypothesis_id(entries: list[dict[str, Any]]) -> str:
    """Return the next sequential `hyp:N` id given the current overlay log."""
    max_n = 0
    for e in entries:
        node = e.get("node") if isinstance(e, dict) else None
        if isinstance(node, dict):
            m = _HYP_ID_RE.match(str(node.get("id", "")))
            if m:
                max_n = max(max_n, int(m.group(1)))
    return f"hyp:{max_n + 1}"


def add_node_entry(
    *, node_id: str, label: str, note: str | None = None,
    kind: str = "hypothesis", author: str = "agent", ts: float | None = None,
) -> dict[str, Any]:
    """Build an `add_node` overlay entry (caller appends it)."""
    return {
        "op": "add_node",
        "node": {
            "id": node_id, "kind": kind, "label": label,
            "note": note or "", "author": author,
        },
        "ts": ts if ts is not None else time.time(),
    }


def add_edge_entry(
    *, src: str, dst: str, kind: str = "path", note: str | None = None,
    author: str = "agent", ts: float | None = None,
) -> dict[str, Any]:
    """Build an `add_edge` overlay entry (caller appends it)."""
    return {
        "op": "add_edge",
        "edge": {
            "from": src, "to": dst, "kind": kind,
            "note": note or "", "author": author,
        },
        "ts": ts if ts is not None else time.time(),
    }


def remove_node_entry(
    *, node_id: str, author: str = "operator", ts: float | None = None,
) -> dict[str, Any]:
    """Build a `remove_node` tombstone. The store is append-only, so removal
    is a forward entry that `fold_overlay` honours by dropping the authored
    node (and its incident authored edges). Only overlay-authored nodes can
    be removed — vault-derived truth is never deleted from the graph."""
    return {
        "op": "remove_node", "target": node_id, "author": author,
        "ts": ts if ts is not None else time.time(),
    }


def remove_edge_entry(
    *, src: str, dst: str, kind: str = "path",
    author: str = "operator", ts: float | None = None,
) -> dict[str, Any]:
    """Build a `remove_edge` tombstone (drops one authored edge on fold)."""
    return {
        "op": "remove_edge", "edge": {"from": src, "to": dst, "kind": kind},
        "author": author, "ts": ts if ts is not None else time.time(),
    }


def _recompute_stats(nodes: list[dict[str, Any]], edges: list[dict[str, Any]]) -> dict[str, Any]:
    by_kind: dict[str, int] = {}
    for n in nodes:
        k = str(n.get("kind", "unknown"))
        by_kind[k] = by_kind.get(k, 0) + 1
    cvsss = [
        n["cvss"] for n in nodes
        if n.get("kind") == "finding" and isinstance(n.get("cvss"), (int, float))
    ]
    return {
        "nodes": len(nodes),
        "edges": len(edges),
        "by_kind": by_kind,
        "max_cvss": max(cvsss) if cvsss else None,
        "chains": sum(1 for n in nodes if n.get("is_chain")),
        "overlay_nodes": sum(1 for n in nodes if n.get("overlay")),
        "overlay_edges": sum(1 for e in edges if e.get("overlay")),
    }


def fold_overlay(
    graph: dict[str, Any], entries: list[dict[str, Any]],
) -> dict[str, Any]:
    """Replay the overlay log onto a derived graph → merged ``{nodes, edges, stats}``.

    Overlay nodes/edges are tagged ``overlay: True`` so the canvas can render
    them distinctly (dashed, author-attributed). A node whose id already
    exists is ignored (the derived graph wins); edges are always appended
    (the frontend drops any whose endpoints are absent).
    """
    base_ids = {n["id"] for n in graph.get("nodes", [])}
    nodes = list(graph.get("nodes", []))
    edges = list(graph.get("edges", []))
    ids = set(base_ids)
    removed_nodes: set[str] = set()
    removed_edges: set[tuple[Any, Any, Any]] = set()
    for e in entries:
        op = e.get("op")
        if op == "add_node":
            node = e.get("node")
            if not isinstance(node, dict):
                continue
            nid = node.get("id")
            if not nid or nid in ids:
                continue
            ids.add(nid)
            nodes.append({**node, "overlay": True})
        elif op == "add_edge":
            edge = e.get("edge")
            if isinstance(edge, dict) and edge.get("from") and edge.get("to"):
                edges.append({**edge, "overlay": True})
        elif op == "remove_node":
            target = e.get("target")
            # Only authored nodes are removable — vault truth stays.
            if target and target not in base_ids:
                removed_nodes.add(target)
        elif op == "remove_edge":
            edge = e.get("edge")
            if isinstance(edge, dict) and edge.get("from") and edge.get("to"):
                removed_edges.add((edge["from"], edge["to"], edge.get("kind")))

    if removed_nodes or removed_edges:
        nodes = [n for n in nodes if n["id"] not in removed_nodes]
        edges = [
            x for x in edges
            if x.get("from") not in removed_nodes
            and x.get("to") not in removed_nodes
            and (x.get("from"), x.get("to"), x.get("kind")) not in removed_edges
        ]
    return {"nodes": nodes, "edges": edges, "stats": _recompute_stats(nodes, edges)}
