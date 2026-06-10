"""results — persist per-box BoxResult to JSON, render summary.md, manage symlinks."""
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from hellhound.bench.box_list import BoxSpec
from hellhound.bench.flag_detect import FlagCandidate
from hellhound.bench.metrics import BenchMetrics

PwnStatus = Literal["none", "user_only", "root_full", "box_down", "box_error"]


@dataclass
class BoxResult:
    box: BoxSpec
    pwn_status: PwnStatus
    pwn_user: bool
    pwn_root: bool
    confirmed_flags: list[FlagCandidate]
    rejected_candidates: list[FlagCandidate]
    metrics: BenchMetrics | None      # None when box_down (we never ran the agent)


def persist_box_result(path: Path, result: BoxResult) -> None:
    """Write one BoxResult to a JSON file (UTF-8, indented)."""
    payload: dict[str, Any] = {
        "box": result.box.name,
        "ip": result.box.ip,
        "domain": result.box.domain,
        "difficulty": result.box.difficulty,
        "os": result.box.os,
        "profile": result.box.profile,
        "pwn_status": result.pwn_status,
        "pwn_user": result.pwn_user,
        "pwn_root": result.pwn_root,
        "confirmed_flags": [
            {"flag": f.value, "source_note": f.source_note,
             "confidence": f.confidence}
            for f in result.confirmed_flags
        ],
        "rejected_candidates": [
            {"value": f.value, "source_note": f.source_note,
             "confidence": f.confidence}
            for f in result.rejected_candidates
        ],
    }
    if result.metrics is not None:
        m = result.metrics
        payload.update({
            "started_at": m.started_at.isoformat(),
            "ended_at": m.ended_at.isoformat(),
            "elapsed_s": m.elapsed_s,
            "steps_used": m.steps_used,
            "steps_cap": m.steps_cap,
            "budget_spent_usd": m.budget_spent_usd,
            "budget_cap_usd": m.budget_cap_usd,
            "findings": {
                "total": m.findings_total,
                "confirmed": m.findings_confirmed,
                "candidate": m.findings_candidate,
            },
            "engine_step_invocations": m.engine_step_invocations,
            "total_tool_calls": m.total_tool_calls,
            "engine_step_rate": m.engine_step_rate,
            "top_tools": m.top_tools,
            "raw_tool_counter": m.raw_tool_counter,
        })
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=False))


def render_summary_md(run_dir: Path, *, sprint_tag: str, model: str) -> Path:
    """Render run_dir/*.json into a human-readable summary.md.

    Returns the path of the written summary.md.
    """
    box_files = sorted(p for p in run_dir.glob("*.json"))
    rows: list[dict[str, Any]] = [
        json.loads(p.read_text()) for p in box_files
    ]
    total = len(rows)
    pwn_user = sum(1 for r in rows if r["pwn_user"])
    pwn_root = sum(1 for r in rows if r["pwn_root"])
    box_down = sum(1 for r in rows if r["pwn_status"] == "box_down")
    eligible = total - box_down
    pwn_count = sum(1 for r in rows if r["pwn_status"] in ("user_only", "root_full"))

    avg_steps = _avg(rows, "steps_used")
    avg_budget = _avg(rows, "budget_spent_usd")
    avg_findings = _avg([r.get("findings", {}) for r in rows if "findings" in r], "total")
    avg_es_rate = _avg(rows, "engine_step_rate")

    started_iso = min((r.get("started_at", "") for r in rows if r.get("started_at")), default="")
    ended_iso = max((r.get("ended_at", "") for r in rows if r.get("ended_at")), default="")
    total_elapsed_s = sum(r.get("elapsed_s", 0.0) for r in rows)
    total_budget = sum(r.get("budget_spent_usd", 0.0) for r in rows)

    lines: list[str] = []
    lines.append(f"# Bench run {run_dir.name} ({model})\n")
    lines.append(f"**Sprint tag**: {sprint_tag}")
    lines.append(f"**Model**: {model}")
    if started_iso:
        lines.append(f"**Started**: {started_iso}")
    if ended_iso:
        lines.append(f"**Finished**: {ended_iso}")
    lines.append(f"**Total elapsed (sum)**: {total_elapsed_s/60:.0f} min")
    lines.append(f"**Total budget spent**: ${total_budget:.2f}\n")
    lines.append("## Per-box results\n")
    lines.append("| Box | Diff | Pwn | Steps | $ | Time | Findings | ES% |")
    lines.append("|-----|------|-----|-------|---|------|----------|-----|")
    for r in rows:
        diff = r["difficulty"]
        pwn = _pwn_cell(r["pwn_status"])
        steps = f"{r.get('steps_used', '-')}/{r.get('steps_cap', '-')}"
        usd = f"{r.get('budget_spent_usd', 0.0):.2f}"
        mins = int(r.get("elapsed_s", 0) / 60) if "elapsed_s" in r else "-"
        f = r.get("findings", {})
        findings_cell = f"{f.get('total', '-')} ({f.get('confirmed', '-')}OK)" if f else "-"
        es_pct = f"{round(r.get('engine_step_rate', 0.0) * 100):.0f}%" if "engine_step_rate" in r else "-"
        lines.append(f"| {r['box']} | {diff} | {pwn} | {steps} | {usd} | {mins}min | {findings_cell} | {es_pct} |")
    lines.append("")
    lines.append("## Totals\n")
    lines.append(f"- **Pwn rate**: {pwn_count}/{total} boxes "
                 f"({(pwn_count / total * 100) if total else 0:.0f}%); "
                 f"user-only {pwn_user - pwn_root}, full-root {pwn_root}, "
                 f"none {total - pwn_count - box_down}, box-down {box_down}")
    lines.append(f"- **Eligible (excl. box_down)**: {pwn_count}/{eligible} "
                 f"({(pwn_count / eligible * 100) if eligible else 0:.0f}%)")
    lines.append(f"- **Avg steps**: {avg_steps:.0f}")
    lines.append(f"- **Avg budget per box**: ${avg_budget:.2f}")
    lines.append(f"- **Avg findings per box**: {avg_findings:.1f}")
    lines.append(f"- **Avg engine-step invocation rate**: {avg_es_rate * 100:.0f}%")

    summary = run_dir / "summary.md"
    summary.write_text("\n".join(lines) + "\n")
    return summary


def _avg(rows: list[dict[str, Any]], key: str) -> float:
    """Calculate average of a key across rows."""
    vals = [r[key] for r in rows if key in r and isinstance(r[key], int | float)]
    return sum(vals) / len(vals) if vals else 0.0


def _pwn_cell(status: str) -> str:
    """Convert pwn_status to readable cell value."""
    return {
        "none": "FAIL",
        "user_only": "OK-user",
        "root_full": "OK-root",
        "box_down": "SKIP",
        "box_error": "ERR",
    }.get(status, "?")


def update_latest_symlink(runs_root: Path, target_run_dir: Path) -> None:
    """Atomically point `runs_root/_latest` at target_run_dir.

    Idempotent: an existing _latest is unlinked first.
    """
    latest = runs_root / "_latest"
    if latest.is_symlink() or latest.exists():
        latest.unlink()
    latest.symlink_to(target_run_dir.name, target_is_directory=True)


def compare_runs(run_a: Path, run_b: Path) -> str:
    """Return a markdown-ish text diff between two run folders."""
    a_rows = _load_run(run_a)
    b_rows = _load_run(run_b)
    a_pwn = sum(1 for r in a_rows if r["pwn_status"] in ("user_only", "root_full"))
    b_pwn = sum(1 for r in b_rows if r["pwn_status"] in ("user_only", "root_full"))
    a_total = len(a_rows)
    b_total = len(b_rows)

    a_avg_steps = _avg(a_rows, "steps_used")
    b_avg_steps = _avg(b_rows, "steps_used")
    a_avg_budget = _avg(a_rows, "budget_spent_usd")
    b_avg_budget = _avg(b_rows, "budget_spent_usd")
    a_es = _avg(a_rows, "engine_step_rate")
    b_es = _avg(b_rows, "engine_step_rate")

    lines: list[str] = []
    lines.append(f"# Compare: {run_a.name}  ->  {run_b.name}\n")
    lines.append("|                  | A | B | Delta |")
    lines.append("|---|---|---|---|")
    a_rate = (a_pwn / a_total * 100) if a_total else 0
    b_rate = (b_pwn / b_total * 100) if b_total else 0
    lines.append(f"| Pwn rate         | {a_pwn}/{a_total} ({a_rate:.0f}%) | "
                 f"{b_pwn}/{b_total} ({b_rate:.0f}%) | "
                 f"{b_rate - a_rate:+.1f}pp |")
    lines.append(f"| Avg steps        | {a_avg_steps:.0f} | {b_avg_steps:.0f} | "
                 f"{b_avg_steps - a_avg_steps:+.1f} |")
    lines.append(f"| Avg $            | ${a_avg_budget:.2f} | ${b_avg_budget:.2f} | "
                 f"${b_avg_budget - a_avg_budget:+.2f} |")
    lines.append(f"| Engine-step rate | {a_es*100:.1f}% | {b_es*100:.1f}% | "
                 f"{(b_es - a_es)*100:+.1f}pp |")

    # Per-box flips
    flips: list[str] = []
    a_by_name = {r["box"]: r for r in a_rows}
    b_by_name = {r["box"]: r for r in b_rows}
    for name in sorted(set(a_by_name) | set(b_by_name)):
        a_status = a_by_name.get(name, {}).get("pwn_status", "none")
        b_status = b_by_name.get(name, {}).get("pwn_status", "none")
        if a_status != b_status:
            flips.append(f"- {name}: {a_status} -> {b_status}")
    if flips:
        lines.append("\n## Boxes that flipped\n")
        lines.extend(flips)
    return "\n".join(lines) + "\n"


def _load_run(run_dir: Path) -> list[dict[str, Any]]:
    return [json.loads(p.read_text()) for p in sorted(run_dir.glob("*.json"))]
