"""Offensive attack-graph route — read + operator authoring.

GET serves the vault folded into nodes + edges (G1). POST .../op is the
operator's write side (G4): it appends to the same append-only `graph.jsonl`
overlay the agent writes to, so a hypothesis or attack-path the operator
draws on the canvas shows up for the agent at its next `graph_summary`. Both
directions share one living graph.
"""
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from hellhound.graph.overlay import (
    add_edge_entry,
    add_node_entry,
    append_overlay,
    next_hypothesis_id,
    overlay_path_for,
    read_overlay,
    remove_edge_entry,
    remove_node_entry,
)
from hellhound.web.api.attack_graph import build_attack_graph

router = APIRouter(prefix="/api/graph", tags=["graph"])


def _resolve_vault(name: str, request: Request) -> Path:
    base: Path = request.app.state.engagements_dir
    if "/" in name or ".." in name or name.startswith("."):
        raise HTTPException(status_code=400, detail="bad engagement name")
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base.resolve()):
        raise HTTPException(status_code=400, detail="bad engagement name")
    vault = candidate / "vault"
    if not vault.is_dir():
        raise HTTPException(status_code=404, detail="vault not found")
    return vault


@router.get("/engagements/{name}")
def get_attack_graph(name: str, request: Request) -> dict[str, Any]:
    """Return ``{nodes, edges, stats}`` for the engagement's attack surface."""
    vault = _resolve_vault(name, request)
    return build_attack_graph(vault)


class GraphOpBody(BaseModel):
    """One operator authoring action against the graph overlay.

    op = add_hypothesis | add_path | remove_node | remove_edge.
    """

    op: str
    label: str | None = None
    note: str | None = None
    attach_to: str | None = None
    from_: str | None = Field(default=None, alias="from")
    to: str | None = None
    target: str | None = None

    model_config = {"populate_by_name": True}


@router.post("/engagements/{name}/op")
def post_graph_op(name: str, body: GraphOpBody, request: Request) -> dict[str, Any]:
    """Append an operator authoring action, then return the refolded graph."""
    vault = _resolve_vault(name, request)
    overlay = overlay_path_for(vault)
    ids = {n["id"] for n in build_attack_graph(vault)["nodes"]}

    if body.op == "add_hypothesis":
        label = (body.label or "").strip()
        if not label:
            raise HTTPException(status_code=422, detail="'label' is required")
        if body.attach_to and body.attach_to not in ids:
            raise HTTPException(
                status_code=422, detail=f"unknown node id '{body.attach_to}'"
            )
        node_id = next_hypothesis_id(read_overlay(overlay))
        append_overlay(
            overlay,
            add_node_entry(node_id=node_id, label=label, note=body.note, author="operator"),
        )
        if body.attach_to:
            append_overlay(
                overlay,
                add_edge_entry(
                    src=body.attach_to, dst=node_id, kind="relates",
                    note=body.note, author="operator",
                ),
            )
    elif body.op == "add_path":
        src = (body.from_ or "").strip()
        dst = (body.to or "").strip()
        if not src or not dst:
            raise HTTPException(status_code=422, detail="'from' and 'to' are required")
        missing = [n for n in (src, dst) if n not in ids]
        if missing:
            raise HTTPException(status_code=422, detail=f"unknown node id(s) {missing}")
        append_overlay(
            overlay,
            add_edge_entry(src=src, dst=dst, kind="path", note=body.note, author="operator"),
        )
    elif body.op == "remove_node":
        target = (body.target or "").strip()
        if not target:
            raise HTTPException(status_code=422, detail="'target' is required")
        append_overlay(overlay, remove_node_entry(node_id=target, author="operator"))
    elif body.op == "remove_edge":
        src = (body.from_ or "").strip()
        dst = (body.to or "").strip()
        if not src or not dst:
            raise HTTPException(status_code=422, detail="'from' and 'to' are required")
        append_overlay(overlay, remove_edge_entry(src=src, dst=dst, author="operator"))
    else:
        raise HTTPException(status_code=422, detail=f"unknown op '{body.op}'")

    return build_attack_graph(vault)
