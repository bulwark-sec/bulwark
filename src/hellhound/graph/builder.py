"""Build the offensive attack-surface graph by folding the engagement vault.

Nodes derive from the markdown vault the agent already writes — hosts,
services, findings, creds — and edges encode the offensive relationships:
a service *runs* on a host, a finding *affects* a service/host, a chain
finding is *enabled* by its parent findings, a credential is *on* a host.
No graph DB: the markdown vault is the source of truth. On top of this
derived base, the append-only `graph.jsonl` overlay (agent- and
operator-authored hypothesis nodes / attack-paths) is folded so the read
and write surfaces render as one graph.
"""
import re
from pathlib import Path
from typing import Any

import yaml

from hellhound.graph.overlay import fold_overlay, overlay_path_for, read_overlay

_FINDING_ID_RE = re.compile(r"\bF-\d{3,}\b")
_CHAIN_TITLE_PREFIX = "[CHAIN]"


def _severity_band(cvss: float | None) -> str:
    """Map a CVSS score to a severity band used for node colouring."""
    if cvss is None:
        return "unknown"
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0.0:
        return "low"
    return "info"


def _read(path: Path) -> str:
    try:
        return path.read_text()
    except OSError:
        return ""


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Return (frontmatter dict, body). Empty dict if no/!invalid YAML head."""
    if not text.startswith("---"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    try:
        data = yaml.safe_load(text[3:end])
    except yaml.YAMLError:
        return {}, text
    fm = data if isinstance(data, dict) else {}
    body = text[end + 4:].lstrip("\n")
    return fm, body


def _glob_md(directory: Path) -> list[Path]:
    return sorted(directory.rglob("*.md")) if directory.is_dir() else []


def _chain_parents(fm: dict[str, Any], body: str, self_id: str) -> list[str]:
    """Parent finding ids of a chain finding — scanned from body + evidence
    text (mirrors the findings-summary route so the graph and the board agree)."""
    haystack = body
    evidence = fm.get("evidence")
    if isinstance(evidence, list):
        for ev in evidence:
            if isinstance(ev, dict) and isinstance(ev.get("text"), str):
                haystack += "\n" + ev["text"]
    out: list[str] = []
    seen: set[str] = set()
    for match in _FINDING_ID_RE.findall(haystack):
        if match == self_id or match in seen:
            continue
        seen.add(match)
        out.append(match)
    return out


def build_attack_graph(
    vault_dir: Path, *, overlay_path: Path | None = None,
) -> dict[str, Any]:
    """Fold the vault into ``{nodes, edges, stats}``, then fold the overlay.

    Node ids are namespaced so they're stable + collision-free across kinds:
    ``host:<hostname>``, ``svc:<host>:<port>``, ``find:<F-NNN>``,
    ``cred:<slug>``. Edges: host→service ``runs``, finding→target ``affects``,
    parent→child ``chain``, cred→host ``on``.

    On top of this derived base, the append-only ``graph.jsonl`` overlay
    (agent- and operator-authored hypothesis nodes + attack-path edges) is
    replayed so read and write surfaces render as one graph. Pass
    ``overlay_path`` to override the default engagement-root location.
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    ids: set[str] = set()

    def add_node(node_id: str, **fields: Any) -> None:
        if node_id in ids:
            return
        ids.add(node_id)
        nodes.append({"id": node_id, **fields})

    def _rel(p: Path) -> str:
        return str(p.relative_to(vault_dir))

    # --- hosts ---
    for p in _glob_md(vault_dir / "hosts"):
        fm, _ = _split_frontmatter(_read(p))
        hostname = str(fm.get("hostname") or p.stem)
        add_node(
            f"host:{hostname}", kind="host", label=hostname, rel=_rel(p),
            ip=fm.get("ip"), alive=fm.get("alive"),
            tech_stack=fm.get("tech_stack") or [],
        )

    # --- services (imply their host if the host note was missing) ---
    for p in _glob_md(vault_dir / "services"):
        fm, _ = _split_frontmatter(_read(p))
        host = str(fm.get("host") or "")
        port = fm.get("port")
        if not host or port is None:
            continue
        svc_id = f"svc:{host}:{port}"
        add_node(
            svc_id, kind="service", label=f"{port}/{fm.get('service') or '?'}",
            rel=_rel(p), host=host, port=port, protocol=fm.get("protocol") or "tcp",
            service=fm.get("service"), banner=fm.get("banner"),
        )
        host_id = f"host:{host}"
        add_node(host_id, kind="host", label=host)  # no-op if already present
        edges.append({"from": host_id, "to": svc_id, "kind": "runs"})

    # --- findings ---
    for p in _glob_md(vault_dir / "findings"):
        fm, body = _split_frontmatter(_read(p))
        fid = str(fm.get("id") or p.stem)
        title = str(fm.get("title") or p.stem)
        cvss = fm.get("cvss")
        is_chain = title.startswith(_CHAIN_TITLE_PREFIX)
        find_id = f"find:{fid}"
        add_node(
            find_id, kind="finding", label=fid, title=title, cvss=cvss, rel=_rel(p),
            status=fm.get("status"), severity=_severity_band(cvss),
            is_chain=is_chain, host=fm.get("host"), port=fm.get("port"),
        )
        host = str(fm.get("host") or "")
        port = fm.get("port")
        if host:
            svc_id = f"svc:{host}:{port}"
            target = svc_id if svc_id in ids else f"host:{host}"
            add_node(f"host:{host}", kind="host", label=host)
            edges.append({"from": find_id, "to": target, "kind": "affects"})
        if is_chain:
            for parent in _chain_parents(fm, body, fid):
                edges.append({"from": f"find:{parent}", "to": find_id, "kind": "chain"})

    # --- creds ---
    for p in _glob_md(vault_dir / "creds"):
        fm, _ = _split_frontmatter(_read(p))
        host = str(fm.get("host") or "")
        cred_id = f"cred:{p.stem}"
        add_node(
            cred_id, kind="cred", label=str(fm.get("username") or p.stem), rel=_rel(p),
            host=host, service=fm.get("service"), source=fm.get("source"),
            verified=fm.get("verified"),
        )
        if host:
            add_node(f"host:{host}", kind="host", label=host)
            edges.append({"from": cred_id, "to": f"host:{host}", "kind": "on"})

    by_kind: dict[str, int] = {}
    for n in nodes:
        by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
    cvsss = [n["cvss"] for n in nodes if n.get("kind") == "finding" and isinstance(n.get("cvss"), (int, float))]
    stats = {
        "nodes": len(nodes),
        "edges": len(edges),
        "by_kind": by_kind,
        "max_cvss": max(cvsss) if cvsss else None,
        "chains": sum(1 for n in nodes if n.get("is_chain")),
    }
    derived = {"nodes": nodes, "edges": edges, "stats": stats}

    path = overlay_path if overlay_path is not None else overlay_path_for(vault_dir)
    entries = read_overlay(path)
    if not entries:
        return derived
    return fold_overlay(derived, entries)


_KIND_ORDER = ["host", "service", "finding", "cred", "hypothesis"]
_KIND_HEADING = {
    "host": "Hosts", "service": "Services", "finding": "Findings",
    "cred": "Credentials", "hypothesis": "Hypotheses (authored)",
}
_LIST_CAP = 60


def summarize_graph(graph: dict[str, Any]) -> str:
    """Render the folded graph as a compact text brief for the agent to reason
    over. Lists node ids (so the agent can reference them in ``graph_add``)
    grouped by kind, then the edges. Each list is capped so a sprawling graph
    can't blow the context window."""
    nodes = graph.get("nodes", [])
    edges = graph.get("edges", [])
    stats = graph.get("stats", {})
    by_id = {n["id"]: n for n in nodes}

    lines: list[str] = []
    head = (
        f"# Attack graph — {stats.get('nodes', len(nodes))} nodes, "
        f"{stats.get('edges', len(edges))} edges"
    )
    extra = []
    if stats.get("chains"):
        extra.append(f"{stats['chains']} chain(s)")
    if stats.get("max_cvss") is not None:
        extra.append(f"max CVSS {stats['max_cvss']}")
    if stats.get("overlay_nodes"):
        extra.append(f"{stats['overlay_nodes']} authored node(s)")
    if extra:
        head += " · " + ", ".join(extra)
    lines.append(head)

    grouped: dict[str, list[dict[str, Any]]] = {}
    for n in nodes:
        grouped.setdefault(str(n.get("kind", "other")), []).append(n)

    for kind in _KIND_ORDER:
        group = grouped.get(kind)
        if not group:
            continue
        lines.append(f"\n## {_KIND_HEADING.get(kind, kind)}")
        for n in group[:_LIST_CAP]:
            lines.append(f"- {n['id']}  {_node_brief(n)}")
        if len(group) > _LIST_CAP:
            lines.append(f"- … +{len(group) - _LIST_CAP} more")

    if edges:
        lines.append("\n## Edges")
        for e in edges[:_LIST_CAP]:
            tag = f"  ({e['note']})" if e.get("note") else ""
            lines.append(f"- {e.get('from')} --{e.get('kind')}--> {e.get('to')}{tag}")
        if len(edges) > _LIST_CAP:
            lines.append(f"- … +{len(edges) - _LIST_CAP} more")

    if not nodes:
        lines.append("\n(graph is empty — no hosts/services/findings discovered yet)")
    _ = by_id  # reserved for future cross-referencing
    return "\n".join(lines)


def _node_brief(n: dict[str, Any]) -> str:
    kind = n.get("kind")
    if kind == "host":
        bits = [str(n.get("label", ""))]
        if n.get("ip"):
            bits.append(str(n["ip"]))
        tech = n.get("tech_stack") or []
        if isinstance(tech, list) and tech:
            bits.append("[" + ", ".join(str(t) for t in tech[:4]) + "]")
        return "  ".join(bits)
    if kind == "service":
        return "  ".join(str(x) for x in [n.get("label"), n.get("banner")] if x)
    if kind == "finding":
        meta = []
        if n.get("cvss") is not None:
            meta.append(str(n["cvss"]))
        if n.get("severity"):
            meta.append(str(n["severity"]))
        if n.get("status"):
            meta.append(str(n["status"]))
        prefix = f"[{' '.join(meta)}] " if meta else ""
        return f"{prefix}{n.get('title', n.get('label', ''))}"
    if kind == "cred":
        host = f" @ {n['host']}" if n.get("host") else ""
        return f"{n.get('label', '')}{host}"
    if kind == "hypothesis":
        author = f" ({n['author']})" if n.get("author") else ""
        note = f" — {n['note']}" if n.get("note") else ""
        return f"{n.get('label', '')}{author}{note}"
    return str(n.get("label", ""))
