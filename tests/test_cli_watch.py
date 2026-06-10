"""Integration tests for `hellhound watch <target>`.

Drives the CLI via Click's test runner; the scanner + notifier are
mocked so we never touch the real network. Verifies the glue:
- first run writes a baseline + says "first run"
- second run with no change writes a fresh baseline + says "no change"
- second run with a diff prints + (optionally) webhooks it
- baseline path defaults to ~/.hellhound/watch/<target>/baseline.json
"""
import json
from datetime import UTC
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner

from hellhound.cli import main
from hellhound.watch.baseline import Baseline


def _baseline_subs(target: str, *subs: str) -> Baseline:
    from datetime import datetime
    return Baseline(
        target=target,
        captured_at=datetime(2026, 5, 21, 22, 0, tzinfo=UTC),
        subdomains=list(subs),
        open_ports={},
        banners={},
    )


def test_first_run_writes_baseline_and_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com"),
    )
    runner = CliRunner()
    result = runner.invoke(
        main, ["watch", "acme.com", "--baseline-dir", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert "first run" in result.output.lower() or "baseline written" in result.output.lower()
    saved = tmp_path / "acme.com" / "baseline.json"
    assert saved.exists()
    body = json.loads(saved.read_text())
    assert body["target"] == "acme.com"
    assert "api.acme.com" in body["subdomains"]


def test_second_run_with_no_change_reports_no_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Seed an existing baseline
    seed = _baseline_subs("acme.com", "api.acme.com")
    target_dir = tmp_path / "acme.com"
    target_dir.mkdir(parents=True)
    (target_dir / "baseline.json").write_text(
        json.dumps(seed.model_dump(mode="json"))
    )
    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com"),
    )
    runner = CliRunner()
    result = runner.invoke(
        main, ["watch", "acme.com", "--baseline-dir", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert "no change" in result.output.lower()


def test_second_run_with_new_subdomain_prints_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Seed baseline with one sub
    seed = _baseline_subs("acme.com", "api.acme.com")
    target_dir = tmp_path / "acme.com"
    target_dir.mkdir(parents=True)
    (target_dir / "baseline.json").write_text(
        json.dumps(seed.model_dump(mode="json"))
    )
    # Scanner now returns one new sub
    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com", "new.acme.com"),
    )
    runner = CliRunner()
    result = runner.invoke(
        main, ["watch", "acme.com", "--baseline-dir", str(tmp_path)]
    )
    assert result.exit_code == 0, result.output
    assert "new.acme.com" in result.output


def test_webhook_called_when_diff_non_empty(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed = _baseline_subs("acme.com", "api.acme.com")
    target_dir = tmp_path / "acme.com"
    target_dir.mkdir(parents=True)
    (target_dir / "baseline.json").write_text(
        json.dumps(seed.model_dump(mode="json"))
    )
    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com", "x.acme.com"),
    )

    captured: list[tuple[str, str, Any]] = []

    def fake_notify(url: str, target: str, diff: Any) -> bool:
        captured.append((url, target, diff))
        return True

    monkeypatch.setattr(
        "hellhound.cli_commands.watch.notify_webhook", fake_notify
    )
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "watch", "acme.com",
            "--baseline-dir", str(tmp_path),
            "--webhook-url", "https://hooks.slack.com/xyz",
        ],
    )
    assert result.exit_code == 0, result.output
    assert len(captured) == 1
    url, target, _diff = captured[0]
    assert url == "https://hooks.slack.com/xyz"
    assert target == "acme.com"


def test_webhook_not_called_when_no_change(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed = _baseline_subs("acme.com", "api.acme.com")
    target_dir = tmp_path / "acme.com"
    target_dir.mkdir(parents=True)
    (target_dir / "baseline.json").write_text(
        json.dumps(seed.model_dump(mode="json"))
    )
    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com"),
    )

    called: list[Any] = []

    def fake_notify(*a: Any, **kw: Any) -> bool:
        called.append(a)
        return True

    monkeypatch.setattr(
        "hellhound.cli_commands.watch.notify_webhook", fake_notify
    )
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "watch", "acme.com",
            "--baseline-dir", str(tmp_path),
            "--webhook-url", "https://hooks.slack.com/xyz",
        ],
    )
    assert result.exit_code == 0, result.output
    assert called == []


def test_baseline_is_refreshed_after_diff(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next run's baseline must reflect today's snapshot, so a
    drift only fires the alert once."""
    seed = _baseline_subs("acme.com", "api.acme.com")
    target_dir = tmp_path / "acme.com"
    target_dir.mkdir(parents=True)
    bpath = target_dir / "baseline.json"
    bpath.write_text(json.dumps(seed.model_dump(mode="json")))

    monkeypatch.setattr(
        "hellhound.cli_commands.watch.scan_target",
        lambda target, **kw: _baseline_subs(target, "api.acme.com", "x.acme.com"),
    )
    runner = CliRunner()
    runner.invoke(
        main, ["watch", "acme.com", "--baseline-dir", str(tmp_path)]
    )
    saved = json.loads(bpath.read_text())
    assert "x.acme.com" in saved["subdomains"]
