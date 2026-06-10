"""Offensive-graph overlay — the write side of the bidirectional graph.

The attack-graph the backend derives from the vault is read-only (it
reflects what the agent has discovered). This package adds an append-only
overlay (`graph.jsonl` at the engagement root) that the agent AND the
operator author: hypothesis nodes and attack-path edges. The graph builder
folds the overlay onto the derived base so both surfaces — read and write —
render as one living graph.
"""
from hellhound.graph.overlay import (
    OVERLAY_FILENAME,
    add_edge_entry,
    add_node_entry,
    append_overlay,
    fold_overlay,
    next_hypothesis_id,
    overlay_path_for,
    read_overlay,
)

__all__ = [
    "OVERLAY_FILENAME",
    "add_edge_entry",
    "add_node_entry",
    "append_overlay",
    "fold_overlay",
    "next_hypothesis_id",
    "overlay_path_for",
    "read_overlay",
]
