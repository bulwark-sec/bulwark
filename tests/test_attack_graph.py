"""Tests for the offensive attack-graph builder (folds the vault → nodes+edges)."""
from pathlib import Path

from hellhound.graph.overlay import add_edge_entry, add_node_entry, append_overlay
from hellhound.web.api.attack_graph import build_attack_graph


def _write(vault: Path, rel: str, frontmatter: str, body: str = "") -> None:
    p = vault / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(f"---\n{frontmatter}\n---\n{body}")


def test_empty_vault_is_empty_graph(tmp_vault: Path) -> None:
    g = build_attack_graph(tmp_vault)
    assert g["nodes"] == []
    assert g["edges"] == []
    assert g["stats"]["nodes"] == 0


def test_host_service_and_finding_build_nodes_and_edges(tmp_vault: Path) -> None:
    _write(tmp_vault, "hosts/api.acme.com.md",
           "hostname: api.acme.com\nip: 10.0.0.5\nalive: true\ntech_stack: [nginx-1.25, express]")
    _write(tmp_vault, "services/api.acme.com-443.md",
           "host: api.acme.com\nport: 443\nprotocol: tcp\nservice: https\nbanner: nginx/1.25")
    _write(tmp_vault, "findings/F-001-sqli.md",
           "id: F-001\ntitle: SQLi in /users\nhost: api.acme.com\nport: 443\ncvss: 8.6\nstatus: confirmed")

    g = build_attack_graph(tmp_vault)
    by_id = {n["id"]: n for n in g["nodes"]}

    assert by_id["host:api.acme.com"]["kind"] == "host"
    assert by_id["host:api.acme.com"]["ip"] == "10.0.0.5"
    assert by_id["svc:api.acme.com:443"]["kind"] == "service"
    assert by_id["find:F-001"]["severity"] == "high"  # cvss 8.6
    assert by_id["find:F-001"]["status"] == "confirmed"

    edges = {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
    assert ("host:api.acme.com", "svc:api.acme.com:443", "runs") in edges
    # finding affects the specific service (it exists), not just the host
    assert ("find:F-001", "svc:api.acme.com:443", "affects") in edges


def test_finding_without_service_falls_back_to_host(tmp_vault: Path) -> None:
    _write(tmp_vault, "hosts/web.acme.com.md", "hostname: web.acme.com\nalive: true")
    _write(tmp_vault, "findings/F-002-x.md",
           "id: F-002\ntitle: thing\nhost: web.acme.com\nport: 80\ncvss: 5.0\nstatus: candidate")
    g = build_attack_graph(tmp_vault)
    edges = {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
    assert ("find:F-002", "host:web.acme.com", "affects") in edges  # no svc node → host


def test_chain_finding_links_to_its_parents(tmp_vault: Path) -> None:
    _write(tmp_vault, "findings/F-001-a.md", "id: F-001\ntitle: A\nhost: h\nport: 1\ncvss: 7.0\nstatus: confirmed")
    _write(tmp_vault, "findings/F-002-b.md", "id: F-002\ntitle: B\nhost: h\nport: 2\ncvss: 7.0\nstatus: confirmed")
    _write(tmp_vault, "findings/F-003-chain.md",
           "id: F-003\ntitle: '[CHAIN] RCE via A + B'\nhost: h\nport: 1\ncvss: 9.4\nstatus: confirmed",
           body="Combines findings: F-001, F-002.")
    g = build_attack_graph(tmp_vault)
    chain_edges = {(e["from"], e["to"]) for e in g["edges"] if e["kind"] == "chain"}
    assert ("find:F-001", "find:F-003") in chain_edges
    assert ("find:F-002", "find:F-003") in chain_edges
    assert g["stats"]["chains"] == 1


def test_credential_links_to_host(tmp_vault: Path) -> None:
    _write(tmp_vault, "creds/postgres-admin.md",
           "host: db.acme.com\nservice: postgres\nport: 5432\nusername: admin\npassword: hunter2\nsource: found-in-config")
    g = build_attack_graph(tmp_vault)
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["cred:postgres-admin"]["kind"] == "cred"
    assert by_id["cred:postgres-admin"]["label"] == "admin"
    edges = {(e["from"], e["to"], e["kind"]) for e in g["edges"]}
    assert ("cred:postgres-admin", "host:db.acme.com", "on") in edges


def test_nodes_carry_their_vault_rel(tmp_vault: Path) -> None:
    # The canvas opens a node's source markdown in the Inspector, so each
    # file-backed node must carry its vault-relative path.
    _write(tmp_vault, "hosts/api.acme.com.md", "hostname: api.acme.com\nalive: true")
    _write(tmp_vault, "findings/F-001-sqli.md",
           "id: F-001\ntitle: SQLi\nhost: api.acme.com\nport: 443\ncvss: 8.6\nstatus: confirmed")
    g = build_attack_graph(tmp_vault)
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["host:api.acme.com"]["rel"] == "hosts/api.acme.com.md"
    assert by_id["find:F-001"]["rel"] == "findings/F-001-sqli.md"


def test_builder_folds_the_overlay(tmp_vault: Path) -> None:
    # The overlay lives at the engagement root (vault's parent). The builder
    # must replay it onto the derived base so authored nodes/edges appear.
    _write(tmp_vault, "findings/F-001.md",
           "id: F-001\ntitle: t\nhost: h\nport: 1\ncvss: 7.0\nstatus: confirmed")
    overlay = tmp_vault.parent / "graph.jsonl"
    append_overlay(overlay, add_node_entry(node_id="hyp:1", label="SSRF pivot", ts=1.0))
    append_overlay(overlay, add_edge_entry(src="find:F-001", dst="hyp:1", kind="path", ts=2.0))

    g = build_attack_graph(tmp_vault)
    by_id = {n["id"]: n for n in g["nodes"]}
    assert by_id["hyp:1"]["overlay"] is True
    assert g["stats"]["overlay_nodes"] == 1
    assert any(e.get("overlay") and e["kind"] == "path" for e in g["edges"])


def test_stats_report_counts_and_max_cvss(tmp_vault: Path) -> None:
    _write(tmp_vault, "hosts/h.md", "hostname: h\nalive: true")
    _write(tmp_vault, "findings/F-001.md", "id: F-001\ntitle: t\nhost: h\nport: 1\ncvss: 9.4\nstatus: confirmed")
    g = build_attack_graph(tmp_vault)
    assert g["stats"]["by_kind"]["host"] == 1
    assert g["stats"]["by_kind"]["finding"] == 1
    assert g["stats"]["max_cvss"] == 9.4
