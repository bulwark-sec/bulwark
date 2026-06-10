"""`hellhound watch <target>` — single watch-mode pass.

Pipeline:
  1. Run a fresh recon scan (DNS via crt.sh + TCP probe + HTTP HEAD).
  2. Compare against the persisted baseline at
     ``<baseline-dir>/<target>/baseline.json``.
  3. Print a markdown diff to stdout and (when ``--webhook-url`` is set)
     POST it to the webhook.
  4. Persist the fresh scan as the new baseline.

The function is sync + single-shot so it composes cleanly with any cron
/ systemd-timer schedule the operator picks. No Docker, no LLM, $0/run.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from hellhound.watch.baseline import (
    diff_baselines,
    diff_is_empty,
    load_baseline,
    save_baseline,
)
from hellhound.watch.notifier import format_diff_markdown, notify_webhook
from hellhound.watch.scanner import DEFAULT_PORTS, scan_target


@dataclass(frozen=True)
class WatchResult:
    """Returned by run_watch_pass — lets the CLI shape its stdout output
    without re-parsing strings."""

    target: str
    first_run: bool
    diff_markdown: str
    diff_is_empty: bool
    baseline_path: Path
    webhook_ok: bool | None  # None when no webhook configured


def run_watch_pass(
    target: str,
    *,
    baseline_dir: Path,
    webhook_url: str | None = None,
    ports: tuple[int, ...] = DEFAULT_PORTS,
    timeout: float = 2.0,
) -> WatchResult:
    """Execute one watch pass. Always writes the fresh baseline to disk so
    a drift only fires its alert once."""
    baseline_path = baseline_dir / target / "baseline.json"
    fresh = scan_target(target, ports=ports, timeout=timeout)
    prior = load_baseline(baseline_path)

    if prior is None:
        save_baseline(baseline_path, fresh)
        return WatchResult(
            target=target,
            first_run=True,
            diff_markdown="",
            diff_is_empty=True,
            baseline_path=baseline_path,
            webhook_ok=None,
        )

    diff = diff_baselines(prior, fresh)
    save_baseline(baseline_path, fresh)
    markdown = format_diff_markdown(target, diff)
    empty = diff_is_empty(diff)

    webhook_ok: bool | None = None
    if webhook_url and not empty:
        webhook_ok = notify_webhook(webhook_url, target, diff)

    return WatchResult(
        target=target,
        first_run=False,
        diff_markdown=markdown,
        diff_is_empty=empty,
        baseline_path=baseline_path,
        webhook_ok=webhook_ok,
    )
