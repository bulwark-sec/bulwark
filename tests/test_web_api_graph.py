"""Integration test for the /api/graph attack-graph route."""
from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def _seed_vault(engagements: Path, name: str) -> None:
    vault = engagements / name / "vault"
    (vault / "hosts").mkdir(parents=True)
    (vault / "services").mkdir(parents=True)
    (vault / "findings").mkdir(parents=True)
    (vault / "hosts" / "api.acme.com.md").write_text(
        "---\nhostname: api.acme.com\nip: 10.0.0.5\nalive: true\n---\n"
    )
    (vault / "services" / "api.acme.com-443.md").write_text(
        "---\nhost: api.acme.com\nport: 443\nservice: https\n---\n"
    )
    (vault / "findings" / "F-001.md").write_text(
        "---\nid: F-001\ntitle: SQLi\nhost: api.acme.com\nport: 443\ncvss: 8.6\nstatus: confirmed\n---\n"
    )


def test_graph_route_returns_nodes_edges_stats(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    _seed_vault(engagements, "eng-1")
    app = create_app(engagements_dir=engagements)
    resp = TestClient(app).get("/api/graph/engagements/eng-1")
    assert resp.status_code == 200
    data = resp.json()
    ids = {n["id"] for n in data["nodes"]}
    assert {"host:api.acme.com", "svc:api.acme.com:443", "find:F-001"} <= ids
    assert any(e["kind"] == "runs" for e in data["edges"])
    assert any(e["kind"] == "affects" for e in data["edges"])
    assert data["stats"]["max_cvss"] == 8.6


def test_graph_route_rejects_path_traversal(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    engagements.mkdir()
    app = create_app(engagements_dir=engagements)
    resp = TestClient(app).get("/api/graph/engagements/..%2f..%2fetc")
    assert resp.status_code in (400, 404)


def test_graph_route_404_for_unknown_engagement(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    engagements.mkdir()
    app = create_app(engagements_dir=engagements)
    resp = TestClient(app).get("/api/graph/engagements/nope")
    assert resp.status_code == 404


def test_op_add_hypothesis_appears_in_graph(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    _seed_vault(engagements, "eng-1")
    client = TestClient(create_app(engagements_dir=engagements))
    resp = client.post(
        "/api/graph/engagements/eng-1/op",
        json={"op": "add_hypothesis", "label": "SSRF pivot", "attach_to": "find:F-001"},
    )
    assert resp.status_code == 200
    data = resp.json()
    hyp = [n for n in data["nodes"] if n["id"] == "hyp:1"]
    assert hyp and hyp[0]["author"] == "operator" and hyp[0]["overlay"] is True
    assert any(e.get("overlay") and e["from"] == "find:F-001" for e in data["edges"])


def test_op_add_path_then_remove_node_roundtrip(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    _seed_vault(engagements, "eng-1")
    client = TestClient(create_app(engagements_dir=engagements))
    # operator drafts a hypothesis...
    client.post(
        "/api/graph/engagements/eng-1/op",
        json={"op": "add_hypothesis", "label": "metadata exfil"},
    )
    # ...draws a path into it...
    drew = client.post(
        "/api/graph/engagements/eng-1/op",
        json={"op": "add_path", "from": "find:F-001", "to": "hyp:1", "note": "if SSRF"},
    )
    assert any(e["kind"] == "path" for e in drew.json()["edges"])
    # ...then deletes the hypothesis — it and its incident edge disappear.
    gone = client.post(
        "/api/graph/engagements/eng-1/op",
        json={"op": "remove_node", "target": "hyp:1"},
    )
    data = gone.json()
    assert all(n["id"] != "hyp:1" for n in data["nodes"])
    assert all(not e.get("overlay") for e in data["edges"])


def test_op_rejects_unknown_node_for_path(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    _seed_vault(engagements, "eng-1")
    client = TestClient(create_app(engagements_dir=engagements))
    resp = client.post(
        "/api/graph/engagements/eng-1/op",
        json={"op": "add_path", "from": "find:F-001", "to": "host:ghost"},
    )
    assert resp.status_code == 422


def test_op_rejects_unknown_op(tmp_path: Path) -> None:
    engagements = tmp_path / "engagements"
    _seed_vault(engagements, "eng-1")
    client = TestClient(create_app(engagements_dir=engagements))
    resp = client.post(
        "/api/graph/engagements/eng-1/op", json={"op": "nonsense"},
    )
    assert resp.status_code == 422
