"""BULWARK CLI entrypoint.

Default ``bulwark run`` boots the web app: FastAPI on localhost:7331,
browser auto-opened. Engagement config, live run, vault explorer, and
bench dashboard all live in the browser — no terminal interaction during
a run.

``bulwark bench run`` keeps a non-interactive code path for batch
benchmarks (CI / unattended sprints). Flag confirmation runs in
auto-confirm mode (every detected high-confidence flag is accepted) —
the operator reviews per-box JSONs after the run, or uses the /bench
web page.

``bulwark commit-lessons <engagement>`` ingests draft-lessons.md into
the cross-engagement lessons.jsonl.

Exit codes:
  0   — completed
  1   — generic failure
  2   — startup precondition failed
  130 — Ctrl+C
"""

import os
import sys
import threading
import webbrowser
from collections.abc import Callable
from datetime import date as _date
from pathlib import Path
from typing import Any

import click
import uvicorn

from hellhound import __version__
from hellhound.bench.box_list import BoxSpec
from hellhound.bench.config import BenchConfig
from hellhound.bench.flag_detect import FlagCandidate
from hellhound.bench.results import PwnStatus, compare_runs
from hellhound.bench.runner import BenchRunner
from hellhound.cli_commands.commit_lessons import (
    commit_lessons as commit_lessons_impl,
)
from hellhound.cli_commands.watch import run_watch_pass
from hellhound.config import (
    Authorization,
    Egress,
    Engagement,
    Scope,
    ScopeConfig,
)
from hellhound.engagement import build_engagement
from hellhound.parent_watchdog import maybe_start_from_env

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_STARTUP = 2
EXIT_CANCELLED = 130

DEFAULT_PORT = 7331


@click.group()
@click.version_option(__version__)
def main() -> None:
    """BULWARK — Silent. Patient. Inevitable."""


@main.command()
@click.option(
    "--host",
    default="127.0.0.1",
    help="Bind host for the local web server.",
)
@click.option(
    "--port",
    default=DEFAULT_PORT,
    type=int,
    help="Bind port for the local web server.",
)
@click.option(
    "--no-browser",
    is_flag=True,
    help="Skip auto-opening the browser (useful for headless dev).",
)
def run(host: str, port: int, no_browser: bool) -> None:
    """Launch the BULWARK web app on localhost."""
    # When spawned as the Tauri desktop sidecar, exit if the shell dies —
    # a PyInstaller one-file worker would otherwise orphan and hold the port.
    maybe_start_from_env()
    url = f"http://{host}:{port}"
    click.echo(f"[+] BULWARK web app: {url}")
    click.echo("[+] Ctrl+C to stop.")
    if not no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()
    uvicorn.run(
        "hellhound.web.api.app:create_app",
        factory=True,
        host=host,
        port=port,
        log_level="info",
    )
    sys.exit(EXIT_OK)


@main.command(name="commit-lessons")
@click.argument("engagement_name")
@click.option(
    "--engagements-dir",
    default="engagements",
    type=click.Path(path_type=Path),
    help="Path to the engagements root (default: ./engagements).",
)
def commit_lessons_cmd(engagement_name: str, engagements_dir: Path) -> None:
    """Ingest <engagement>/draft-lessons.md into <engagements>/lessons.jsonl."""
    eng_dir = Path(engagements_dir).resolve()
    eng_root = eng_dir / engagement_name
    if not eng_root.exists():
        click.echo(f"[!] engagement directory not found: {eng_root}", err=True)
        sys.exit(EXIT_STARTUP)
    result = commit_lessons_impl(
        eng_root=eng_root,
        lessons_path=eng_dir / "lessons.jsonl",
        engagement_name=engagement_name,
    )
    click.echo(f"[+] committed {result.committed} lesson(s)")
    if result.errors:
        for err in result.errors:
            click.echo(f"  [!] error: {err}", err=True)
        sys.exit(EXIT_ERROR)
    sys.exit(EXIT_OK)


@main.command()
@click.argument("target")
@click.option(
    "--baseline-dir",
    default=str(Path.home() / ".hellhound" / "watch"),
    type=click.Path(path_type=Path),
    help="Where per-target baselines live (default: ~/.hellhound/watch).",
)
@click.option(
    "--webhook-url",
    envvar="BULWARK_WATCH_WEBHOOK",
    default=None,
    help=(
        "POST the diff to this URL when something changed (Slack-compatible "
        "JSON shape). Reads BULWARK_WATCH_WEBHOOK from env if unset."
    ),
)
@click.option(
    "--timeout",
    default=2.0,
    type=float,
    help="Per-probe timeout in seconds (default: 2.0).",
)
def watch(
    target: str, baseline_dir: Path, webhook_url: str | None, timeout: float
) -> None:
    """One watch-mode pass on TARGET: recon → diff vs baseline → webhook.

    First-ever run on a target just writes the baseline and exits silently
    (no diff yet). Subsequent runs print a markdown diff and (with
    --webhook-url) POST it. Compose with cron / systemd-timer for nightly
    monitoring. No Docker, no LLM, $0 per run.
    """
    result = run_watch_pass(
        target,
        baseline_dir=baseline_dir,
        webhook_url=webhook_url,
        timeout=timeout,
    )
    if result.first_run:
        click.echo(
            f"[+] first run for {target} — baseline written to "
            f"{result.baseline_path}"
        )
        sys.exit(EXIT_OK)
    if result.diff_is_empty:
        click.echo(f"[+] {target}: no change since last watch.")
    else:
        click.echo(result.diff_markdown)
    if result.webhook_ok is False:
        click.echo("[!] webhook POST failed", err=True)
        sys.exit(EXIT_ERROR)
    sys.exit(EXIT_OK)


@main.group()
def bench() -> None:
    """Benchmark suite — measure pwn-rate against a list of boxes."""


@bench.command(name="run")
@click.argument(
    "list_yaml",
    type=click.Path(exists=True, path_type=Path),
)
@click.option(
    "--runs-dir",
    type=click.Path(path_type=Path),
    default=Path("bench/runs"),
)
@click.option("--sprint-tag", type=str, required=True)
@click.option("--model", type=str, default="kimi-code")
@click.option("--budget-per-box", type=float, default=2.0)
@click.option("--max-steps-per-box", type=int, default=80)
def bench_run(
    list_yaml: Path,
    runs_dir: Path,
    sprint_tag: str,
    model: str,
    budget_per_box: float,
    max_steps_per_box: int,
) -> None:
    """Run a benchmark against the boxes listed in LIST_YAML.

    Auto-confirms every detected high-confidence flag; operator
    reviews per-box JSONs after the run. Use the /bench web page for
    interactive confirmation.
    """
    from hellhound.bench.box_list import load_box_list

    boxes = load_box_list(list_yaml)
    cfg = BenchConfig(
        list_path=list_yaml,
        runs_root=runs_dir,
        budget_per_box=budget_per_box,
        max_steps_per_box=max_steps_per_box,
    )
    runner = BenchRunner(
        cfg=cfg,
        sprint_tag=sprint_tag,
        model=model,
        engagement_factory=_default_engagement_factory(
            model=model,
            budget_per_box=budget_per_box,
            max_steps_per_box=max_steps_per_box,
        ),
    )
    runner.run(boxes=boxes, pwn_confirmer=_auto_confirm_pwn)
    sys.exit(EXIT_OK)


@bench.command(name="compare")
@click.argument("run_a", type=click.Path(exists=True, path_type=Path))
@click.argument("run_b", type=click.Path(exists=True, path_type=Path))
def bench_compare(run_a: Path, run_b: Path) -> None:
    """Diff two bench runs — print markdown delta to stdout."""
    click.echo(compare_runs(run_a, run_b))
    sys.exit(EXIT_OK)


def _auto_confirm_pwn(
    _box: BoxSpec, candidates: list[FlagCandidate]
) -> tuple[PwnStatus, list[FlagCandidate], list[FlagCandidate]]:
    """Bench CLI auto-confirmer: accept every high-confidence candidate
    as user-flag, drop the low-confidence ones. Cannot distinguish
    user_only vs root_full without operator input — the human reviews
    per-box JSONs after the run."""
    confirmed = [c for c in candidates if c.confidence == "high"]
    rejected = [c for c in candidates if c.confidence != "high"]
    status: PwnStatus = "user_only" if confirmed else "none"
    return status, confirmed, rejected


def _default_engagement_factory(
    *,
    model: str,
    budget_per_box: float,
    max_steps_per_box: int,
) -> Callable[..., Any]:
    """Curry build_engagement with operator-provided model + budget.

    Used by ``hellhound bench run`` to spawn one engagement per box.
    A synthetic ScopeConfig is fabricated from the BoxSpec (HTB-cloud
    bench mode — no real authorization PDF; ``hash`` is a placeholder
    accepted by the Authorization regex).
    """
    api_key = os.environ.get("BULWARK_API_KEY", "")

    def factory(box: BoxSpec, run_dir: Path) -> Any:
        cfg = ScopeConfig(
            engagement=Engagement(client=box.name, date=_date.today()),
            authorization=Authorization(
                hash="sha256:" + "0" * 64,
                signed_pdf="bench-fake-auth.pdf",
            ),
            scope=Scope(
                ips=[f"{box.ip}/32"],
                domains=[box.domain] if box.domain else [],
            ),
            egress=Egress(provider="ipify", expected_ip=""),
            budget_usd=budget_per_box,
            stealth_profile=box.profile,
        )
        return build_engagement(
            cfg,
            engagements_dir=run_dir,
            provider="kimi-code",
            api_key=api_key,
            model=model,
            max_steps=max_steps_per_box,
        )

    return factory
