"""Back-compat facade — the attack-graph builder now lives in `hellhound.graph`.

The builder is domain logic (it folds the vault + overlay into a graph), not
web logic, so it moved to the neutral `hellhound.graph` package the agent
tools can import without depending on `web`. This module re-exports it so the
web routes and the ~existing tests keep importing from here unchanged.
"""
from hellhound.graph.builder import build_attack_graph as build_attack_graph
from hellhound.graph.builder import summarize_graph as summarize_graph

__all__ = ["build_attack_graph", "summarize_graph"]
