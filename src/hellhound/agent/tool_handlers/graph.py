"""Offensive-graph tool handlers — the agent's read/write access to the
living attack graph (G3).

`graph_summary` lets the agent read the current attack surface (derived
vault + authored overlay) as a compact brief it can reason over.
`graph_add` lets the agent author the graph back: a forward-looking
hypothesis node, or an attack-path edge between two existing nodes. Both
operate on the engagement-root `graph.jsonl` overlay, resolved from the
vault. This is the bidirectional half of the graph: the agent both reads
the surface to plan and writes its reasoning so the operator (and its
later self) sees it.
"""
from collections.abc import Callable
from typing import Any

from hellhound.audit import AuditLog
from hellhound.graph.builder import build_attack_graph, summarize_graph
from hellhound.graph.overlay import (
    add_edge_entry,
    add_node_entry,
    append_overlay,
    next_hypothesis_id,
    overlay_path_for,
    read_overlay,
)
from hellhound.guards import ScopeGuard
from hellhound.sandbox import Sandbox
from hellhound.vault import Vault


def _handle_graph_summary(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'graph_summary' requires vault")
    graph = build_attack_graph(vault.root)
    content = summarize_graph(graph)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "nodes": graph["stats"]["nodes"], "edges": graph["stats"]["edges"],
        })
    return content, False


def _handle_graph_add(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'graph_add' requires vault")
    kind = str(args.get("kind", "")).strip()
    overlay = overlay_path_for(vault.root)

    if kind == "hypothesis":
        label = str(args.get("label", "")).strip()
        if not label:
            return "graph_add(hypothesis) requires a non-empty 'label'", True
        note = args.get("note")
        attach_to = args.get("attach_to")
        # Validate an attach target up-front so we don't write a dangling edge.
        if attach_to:
            known = {n["id"] for n in build_attack_graph(vault.root)["nodes"]}
            if attach_to not in known:
                return (
                    f"unknown node id '{attach_to}' — call graph_summary to see "
                    f"valid ids before attaching a hypothesis",
                    True,
                )
        entries = read_overlay(overlay)
        node_id = next_hypothesis_id(entries)
        append_overlay(overlay, add_node_entry(node_id=node_id, label=label, note=note))
        if attach_to:
            append_overlay(
                overlay,
                add_edge_entry(src=str(attach_to), dst=node_id, kind="relates", note=note),
            )
        if audit is not None:
            audit.append({
                "event": "tool.result", "name": name,
                "added": node_id, "attach_to": attach_to,
            })
        suffix = f" linked from {attach_to}" if attach_to else ""
        return f"added hypothesis {node_id}{suffix}: {label}", False

    if kind == "path":
        src = str(args.get("from", "")).strip()
        dst = str(args.get("to", "")).strip()
        if not src or not dst:
            return "graph_add(path) requires both 'from' and 'to' node ids", True
        known = {n["id"] for n in build_attack_graph(vault.root)["nodes"]}
        missing = [n for n in (src, dst) if n not in known]
        if missing:
            return (
                f"unknown node id(s) {missing} — call graph_summary to see valid "
                f"ids before drawing an attack path",
                True,
            )
        append_overlay(
            overlay,
            add_edge_entry(src=src, dst=dst, kind="path", note=args.get("note")),
        )
        if audit is not None:
            audit.append({
                "event": "tool.result", "name": name, "path": f"{src}->{dst}",
            })
        return f"added attack path {src} → {dst}", False

    return (
        f"graph_add: unknown kind '{kind}' — expected 'hypothesis' or 'path'",
        True,
    )


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "graph_summary": _handle_graph_summary,
    "graph_add": _handle_graph_add,
}
