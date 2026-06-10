"""Read-only bench routes: runs list, per-run summary, per-box detail,
compare two runs. Wraps the existing src/hellhound/bench utilities so
the web page is just a presentation layer over what `hellhound bench
run` already produces on disk.
"""

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from hellhound.bench.results import compare_runs

router = APIRouter(prefix="/api/bench", tags=["bench"])


@router.get("/runs")
def list_runs(request: Request) -> dict[str, list[dict[str, Any]]]:
    base: Path = request.app.state.bench_runs_dir
    if not base.exists():
        return {"runs": []}
    runs: list[dict[str, Any]] = []
    for child in sorted(base.iterdir(), reverse=True):
        if not child.is_dir() or child.name.startswith("_"):
            continue
        box_count = sum(1 for _ in child.glob("*.json"))
        runs.append(
            {
                "name": child.name,
                "modified_at": child.stat().st_mtime,
                "box_count": box_count,
                "has_summary": (child / "summary.md").is_file(),
            }
        )
    return {"runs": runs}


@router.get("/runs/{name}/summary")
def get_summary(name: str, request: Request) -> dict[str, str]:
    run_dir = _resolve_run(name, request)
    summary = run_dir / "summary.md"
    if not summary.is_file():
        raise HTTPException(status_code=404, detail="summary.md not found")
    return {"name": name, "summary_md": summary.read_text()}


@router.get("/runs/{name}/boxes")
def list_boxes(name: str, request: Request) -> dict[str, Any]:
    run_dir = _resolve_run(name, request)
    boxes: list[dict[str, Any]] = []
    for path in sorted(run_dir.glob("*.json")):
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        boxes.append(data)
    return {"name": name, "boxes": boxes}


@router.get("/runs/{name}/boxes/{box}")
def get_box(name: str, box: str, request: Request) -> dict[str, Any]:
    run_dir = _resolve_run(name, request)
    if "/" in box or ".." in box:
        raise HTTPException(status_code=400, detail="bad box name")
    target = run_dir / f"{box}.json"
    if not target.is_file():
        raise HTTPException(status_code=404, detail="box result not found")
    try:
        return json.loads(target.read_text())  # type: ignore[no-any-return]
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=500, detail=f"corrupt box JSON: {exc}"
        ) from exc


@router.get("/compare")
def compare(a: str, b: str, request: Request) -> dict[str, str]:
    run_a = _resolve_run(a, request)
    run_b = _resolve_run(b, request)
    return {"a": a, "b": b, "markdown": compare_runs(run_a, run_b)}


def _resolve_run(name: str, request: Request) -> Path:
    base: Path = request.app.state.bench_runs_dir
    if "/" in name or ".." in name or name.startswith("."):
        raise HTTPException(status_code=400, detail="bad run name")
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base.resolve()):
        raise HTTPException(status_code=400, detail="bad run name")
    if not candidate.is_dir():
        raise HTTPException(status_code=404, detail="run not found")
    return candidate
