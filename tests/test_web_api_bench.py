"""Bench routes: list runs, summary, per-box detail, compare."""

import json
from pathlib import Path

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app


def _box_payload(name: str, *, pwn_status: str = "user_only") -> dict[str, object]:
    return {
        "box": name,
        "ip": "10.10.10.42",
        "domain": None,
        "difficulty": "easy",
        "os": "linux",
        "profile": "stealth",
        "pwn_status": pwn_status,
        "pwn_user": pwn_status in ("user_only", "root_full"),
        "pwn_root": pwn_status == "root_full",
        "confirmed_flags": [],
        "rejected_candidates": [],
    }


def _seed_run(
    runs_root: Path,
    name: str,
    boxes: dict[str, str],
    *,
    summary: str | None = None,
) -> Path:
    run_dir = runs_root / name
    run_dir.mkdir(parents=True, exist_ok=True)
    for box, status in boxes.items():
        (run_dir / f"{box}.json").write_text(
            json.dumps(_box_payload(box, pwn_status=status))
        )
    if summary is not None:
        (run_dir / "summary.md").write_text(summary)
    return run_dir


def test_list_runs_empty_when_dir_missing(tmp_path: Path) -> None:
    app = create_app(bench_runs_dir=tmp_path / "nope")
    resp = TestClient(app).get("/api/bench/runs")
    assert resp.status_code == 200
    assert resp.json() == {"runs": []}


def test_list_runs_skips_underscore_dirs(tmp_path: Path) -> None:
    _seed_run(tmp_path, "2026-05-13T10-v4", {"easy-1": "user_only"})
    _seed_run(tmp_path, "_archive", {"easy-1": "user_only"})

    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs")
    assert resp.status_code == 200
    names = [r["name"] for r in resp.json()["runs"]]
    assert names == ["2026-05-13T10-v4"]


def test_list_runs_counts_boxes_and_summary_flag(tmp_path: Path) -> None:
    _seed_run(
        tmp_path,
        "2026-05-13T10-v4",
        {"easy-1": "user_only", "easy-2": "root_full"},
        summary="# sum",
    )
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs")
    body = resp.json()["runs"][0]
    assert body["box_count"] == 2
    assert body["has_summary"] is True


def test_get_summary_returns_markdown(tmp_path: Path) -> None:
    _seed_run(
        tmp_path,
        "2026-05-13T10-v4",
        {"easy-1": "user_only"},
        summary="# Sprint v4 baseline\npwn-rate: 1/1",
    )
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs/2026-05-13T10-v4/summary")
    assert resp.status_code == 200
    body = resp.json()
    assert "pwn-rate: 1/1" in body["summary_md"]


def test_list_boxes_returns_parsed_jsons(tmp_path: Path) -> None:
    _seed_run(
        tmp_path,
        "2026-05-13T10-v4",
        {"easy-1": "user_only", "easy-2": "none"},
    )
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs/2026-05-13T10-v4/boxes")
    boxes = {b["box"]: b for b in resp.json()["boxes"]}
    assert boxes["easy-1"]["pwn_user"] is True
    assert boxes["easy-2"]["pwn_status"] == "none"


def test_get_box_returns_single_box_payload(tmp_path: Path) -> None:
    _seed_run(tmp_path, "2026-05-13T10-v4", {"easy-1": "root_full"})
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs/2026-05-13T10-v4/boxes/easy-1")
    assert resp.status_code == 200
    assert resp.json()["pwn_status"] == "root_full"


def test_compare_returns_markdown_delta(tmp_path: Path) -> None:
    _seed_run(tmp_path, "run-a", {"box-1": "none"})
    _seed_run(tmp_path, "run-b", {"box-1": "user_only"})
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get(
        "/api/bench/compare",
        params={"a": "run-a", "b": "run-b"},
    )
    assert resp.status_code == 200
    md = resp.json()["markdown"]
    assert isinstance(md, str)
    assert len(md) > 0


def test_run_traversal_rejected(tmp_path: Path) -> None:
    (tmp_path.parent / "secret").mkdir(exist_ok=True)
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs/..%2Fsecret/summary")
    assert resp.status_code in {400, 404, 422}


def test_get_run_404_for_unknown(tmp_path: Path) -> None:
    app = create_app(bench_runs_dir=tmp_path)
    resp = TestClient(app).get("/api/bench/runs/missing-run/summary")
    assert resp.status_code == 404
