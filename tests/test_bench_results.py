"""Tests for results.persist_box_result + render_summary_md + symlink."""
import json
from datetime import UTC, datetime
from pathlib import Path

from hellhound.bench.box_list import BoxSpec
from hellhound.bench.flag_detect import FlagCandidate
from hellhound.bench.metrics import BenchMetrics
from hellhound.bench.results import BoxResult, persist_box_result


def _make_metrics() -> BenchMetrics:
    started = datetime(2026, 5, 12, 20, 0, tzinfo=UTC)
    return BenchMetrics(
        started_at=started,
        ended_at=datetime(2026, 5, 12, 20, 42, tzinfo=UTC),
        elapsed_s=2520.0,
        steps_used=47,
        steps_cap=80,
        budget_spent_usd=0.31,
        budget_cap_usd=2.0,
        findings_total=6,
        findings_confirmed=5,
        findings_candidate=1,
        engine_step_invocations=2,
        total_tool_calls=64,
        engine_step_rate=0.031,
        top_tools=[("execute", 22), ("http", 14), ("read_note", 9), ("write_note", 8), ("recon", 6)],
        raw_tool_counter={"execute": 22, "http": 14, "read_note": 9, "write_note": 8, "recon": 6, "vault_summary": 5},
    )


def test_persist_box_result_writes_json(tmp_path: Path) -> None:
    box = BoxSpec(name="logging", ip="10.129.53.88", difficulty="medium", os="windows")
    metrics = _make_metrics()
    result = BoxResult(
        box=box, pwn_status="user_only", pwn_user=True, pwn_root=False,
        confirmed_flags=[FlagCandidate(
            value="abc123def4567890abc123def4567890",
            source_note="findings/F-005.md",
            confidence="high",
            surrounding_context="user.txt contained abc123...",
        )],
        rejected_candidates=[],
        metrics=metrics,
    )
    out = tmp_path / "logging.json"
    persist_box_result(out, result)
    data = json.loads(out.read_text())
    assert data["box"] == "logging"
    assert data["pwn_status"] == "user_only"
    assert data["pwn_user"] is True
    assert data["pwn_root"] is False
    assert data["steps_used"] == 47
    assert data["budget_spent_usd"] == 0.31
    assert data["findings"]["confirmed"] == 5
    assert len(data["confirmed_flags"]) == 1
    assert data["confirmed_flags"][0]["flag"] == "abc123def4567890abc123def4567890"


def test_persist_box_result_box_down_metrics_optional(tmp_path: Path) -> None:
    box = BoxSpec(name="forest", ip="10.129.53.10", difficulty="easy", os="windows")
    result = BoxResult(
        box=box, pwn_status="box_down", pwn_user=False, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=None,
    )
    out = tmp_path / "forest.json"
    persist_box_result(out, result)
    data = json.loads(out.read_text())
    assert data["pwn_status"] == "box_down"
    assert "steps_used" not in data  # no metrics means no metric fields


def test_render_summary_md_table(tmp_path: Path) -> None:
    from hellhound.bench.results import render_summary_md
    # Two boxes already persisted by prior tests-style setup
    run_dir = tmp_path / "run-1"
    run_dir.mkdir()
    box1 = BoxSpec(name="logging", ip="10.0.0.1", difficulty="medium", os="windows")
    box2 = BoxSpec(name="forest", ip="10.0.0.2", difficulty="easy", os="windows")
    persist_box_result(run_dir / "logging.json", BoxResult(
        box=box1, pwn_status="none", pwn_user=False, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))
    persist_box_result(run_dir / "forest.json", BoxResult(
        box=box2, pwn_status="user_only", pwn_user=True, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))
    out = render_summary_md(run_dir, sprint_tag="v3.11-baseline", model="kimi-code")
    text = out.read_text()
    assert "v3.11-baseline" in text
    assert "kimi-code" in text
    assert "| logging" in text
    assert "| forest" in text
    assert "Pwn rate" in text
    # 1/2 boxes pwned (forest)
    assert "1/2" in text


def test_update_latest_symlink(tmp_path: Path) -> None:
    from hellhound.bench.results import update_latest_symlink
    runs_root = tmp_path / "runs"
    runs_root.mkdir()
    run_a = runs_root / "2026-05-12-a"
    run_a.mkdir()
    update_latest_symlink(runs_root, run_a)
    latest = runs_root / "_latest"
    assert latest.is_symlink()
    assert latest.resolve() == run_a.resolve()
    # Update again to point to a new run
    run_b = runs_root / "2026-05-12-b"
    run_b.mkdir()
    update_latest_symlink(runs_root, run_b)
    assert latest.resolve() == run_b.resolve()


def test_compare_runs_deltas(tmp_path: Path) -> None:
    from hellhound.bench.results import compare_runs
    # Run A: 1/2 pwn
    run_a = tmp_path / "run-a"
    run_a.mkdir()
    box1 = BoxSpec(name="logging", ip="10.0.0.1", difficulty="medium", os="windows")
    box2 = BoxSpec(name="forest", ip="10.0.0.2", difficulty="easy", os="windows")
    persist_box_result(run_a / "logging.json", BoxResult(
        box=box1, pwn_status="none", pwn_user=False, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))
    persist_box_result(run_a / "forest.json", BoxResult(
        box=box2, pwn_status="user_only", pwn_user=True, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))
    # Run B: 2/2 pwn
    run_b = tmp_path / "run-b"
    run_b.mkdir()
    persist_box_result(run_b / "logging.json", BoxResult(
        box=box1, pwn_status="user_only", pwn_user=True, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))
    persist_box_result(run_b / "forest.json", BoxResult(
        box=box2, pwn_status="user_only", pwn_user=True, pwn_root=False,
        confirmed_flags=[], rejected_candidates=[], metrics=_make_metrics(),
    ))

    out = compare_runs(run_a, run_b)
    assert "Pwn rate" in out
    assert "1/2 (50%)" in out  # run A
    assert "2/2 (100%)" in out  # run B
    assert "logging" in out  # one of the flipped boxes
