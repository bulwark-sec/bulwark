"""Smoke tests for the CLI entrypoint.

`hellhound run` boots the web app (uvicorn + browser).
`hellhound bench run` drives BenchRunner without UI (auto-confirmer).
`hellhound bench compare` prints markdown delta.
`hellhound commit-lessons` ingests draft-lessons.md.
"""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from hellhound.cli import main

# --- help / version ----------------------------------------------------


def test_cli_help_lists_run_command() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["--help"])
    assert result.exit_code == 0
    assert "run" in result.output
    assert "bench" in result.output
    assert "commit-lessons" in result.output


def test_cli_run_help_lists_web_flags() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["run", "--help"])
    assert result.exit_code == 0
    assert "--host" in result.output
    assert "--port" in result.output
    assert "--no-browser" in result.output
    # Old TUI flags should be gone
    for flag in ("--scope", "--provider", "--budget", "--tui", "--dry-run"):
        assert flag not in result.output


def test_cli_version_works() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["--version"])
    assert result.exit_code == 0


# --- hellhound run ----------------------------------------------------


def test_cli_run_invokes_uvicorn_with_default_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_uvicorn_run(app: str, **kwargs: Any) -> None:
        captured["app"] = app
        captured["kwargs"] = kwargs

    monkeypatch.setattr("hellhound.cli.uvicorn.run", fake_uvicorn_run)
    monkeypatch.setattr("hellhound.cli.threading.Timer", lambda *_a, **_kw: MagicMock())

    runner = CliRunner()
    result = runner.invoke(main, ["run", "--no-browser"])
    assert result.exit_code == 0, result.output
    assert captured["app"] == "hellhound.web.api.app:create_app"
    assert captured["kwargs"]["factory"] is True
    assert captured["kwargs"]["host"] == "127.0.0.1"
    assert captured["kwargs"]["port"] == 7331


def test_cli_run_honours_custom_host_and_port(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake_uvicorn_run(_app: str, **kwargs: Any) -> None:
        captured.update(kwargs)

    monkeypatch.setattr("hellhound.cli.uvicorn.run", fake_uvicorn_run)
    monkeypatch.setattr("hellhound.cli.threading.Timer", lambda *_a, **_kw: MagicMock())

    runner = CliRunner()
    result = runner.invoke(
        main, ["run", "--host", "0.0.0.0", "--port", "9999", "--no-browser"]
    )
    assert result.exit_code == 0, result.output
    assert captured["host"] == "0.0.0.0"
    assert captured["port"] == 9999


def test_cli_run_skips_browser_when_no_browser_flag(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("hellhound.cli.uvicorn.run", lambda *_a, **_kw: None)
    timer_calls: list[Any] = []

    def record_timer(*a: Any, **kw: Any) -> Any:
        timer_calls.append((a, kw))
        return MagicMock()

    monkeypatch.setattr("hellhound.cli.threading.Timer", record_timer)

    runner = CliRunner()
    runner.invoke(main, ["run", "--no-browser"])
    assert timer_calls == []  # browser-opener never scheduled


# --- hellhound commit-lessons -----------------------------------------


def test_cli_commit_lessons_invokes_ingester(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from hellhound.cli_commands.commit_lessons import CommitLessonsResult

    captured: dict[str, Any] = {}

    def fake_commit(
        *, eng_root: Path, lessons_path: Path, engagement_name: str
    ) -> CommitLessonsResult:
        captured["eng_root"] = eng_root
        captured["lessons_path"] = lessons_path
        captured["engagement_name"] = engagement_name
        return CommitLessonsResult(committed=2)

    monkeypatch.setattr("hellhound.cli.commit_lessons_impl", fake_commit)

    eng_dir = tmp_path / "engagements" / "2026-05-10-x"
    eng_dir.mkdir(parents=True)
    monkeypatch.chdir(tmp_path)

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "commit-lessons",
            "2026-05-10-x",
            "--engagements-dir",
            str(tmp_path / "engagements"),
        ],
    )
    assert result.exit_code == 0, result.output
    assert captured["eng_root"] == eng_dir
    assert captured["lessons_path"].name == "lessons.jsonl"
    assert captured["engagement_name"] == "2026-05-10-x"


def test_cli_commit_lessons_missing_engagement_dir_returns_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "commit-lessons",
            "does-not-exist",
            "--engagements-dir",
            str(tmp_path / "engagements"),
        ],
    )
    assert result.exit_code == 2
    assert "not found" in result.output


# --- hellhound bench run / compare ------------------------------------


def test_cli_bench_run_calls_runner_with_auto_confirmer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`hellhound bench run` constructs BenchRunner and drives it with
    the auto-confirmer — no TUI in the loop."""
    captured: dict[str, Any] = {}

    class _StubRunner:
        def __init__(self, **kwargs: Any) -> None:
            captured["init_kwargs"] = kwargs
            self.sprint_tag = kwargs.get("sprint_tag")
            self.model = kwargs.get("model")

        def run(self, **kwargs: Any) -> None:
            captured["run_kwargs"] = kwargs

    monkeypatch.setattr("hellhound.cli.BenchRunner", _StubRunner)

    list_yaml = tmp_path / "list.yaml"
    list_yaml.write_text(
        "boxes:\n"
        "  - name: logging\n"
        "    ip: 10.129.53.88\n"
        "    difficulty: medium\n"
        "    os: windows\n"
    )

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "bench",
            "run",
            str(list_yaml),
            "--runs-dir",
            str(tmp_path / "runs"),
            "--sprint-tag",
            "v3.11-baseline",
            "--model",
            "kimi-code",
        ],
    )
    assert result.exit_code == 0, result.output
    boxes = captured["run_kwargs"]["boxes"]
    assert [b.name for b in boxes] == ["logging"]
    assert captured["run_kwargs"]["pwn_confirmer"] is not None
    assert captured["init_kwargs"]["sprint_tag"] == "v3.11-baseline"


def test_cli_bench_run_auto_confirmer_accepts_high_confidence_flags() -> None:
    """The auto-confirmer the CLI hands to BenchRunner accepts every
    high-confidence FlagCandidate and rejects low-confidence ones."""
    from hellhound.bench.box_list import BoxSpec
    from hellhound.bench.flag_detect import FlagCandidate
    from hellhound.cli import _auto_confirm_pwn

    box = BoxSpec(name="x", ip="10.0.0.1", difficulty="easy", os="linux")
    high = FlagCandidate(
        value="a" * 32, source_note="notes/x.md", confidence="high",
        surrounding_context="...",
    )
    low = FlagCandidate(
        value="b" * 32, source_note="notes/x.md", confidence="low",
        surrounding_context="...",
    )
    status, confirmed, rejected = _auto_confirm_pwn(box, [high, low])
    assert status == "user_only"
    assert confirmed == [high]
    assert rejected == [low]


def test_cli_bench_run_auto_confirmer_none_when_no_high_confidence() -> None:
    from hellhound.bench.box_list import BoxSpec
    from hellhound.cli import _auto_confirm_pwn

    box = BoxSpec(name="x", ip="10.0.0.1", difficulty="easy", os="linux")
    status, confirmed, rejected = _auto_confirm_pwn(box, [])
    assert status == "none"
    assert confirmed == []
    assert rejected == []


def test_cli_bench_compare_emits_markdown(tmp_path: Path) -> None:
    from hellhound.bench.box_list import BoxSpec
    from hellhound.bench.results import BoxResult, persist_box_result

    box = BoxSpec(name="logging", ip="10.0.0.1", difficulty="medium", os="windows")
    run_a = tmp_path / "a"
    run_a.mkdir()
    persist_box_result(
        run_a / "logging.json",
        BoxResult(
            box=box,
            pwn_status="none",
            pwn_user=False,
            pwn_root=False,
            confirmed_flags=[],
            rejected_candidates=[],
            metrics=None,
        ),
    )
    run_b = tmp_path / "b"
    run_b.mkdir()
    persist_box_result(
        run_b / "logging.json",
        BoxResult(
            box=box,
            pwn_status="user_only",
            pwn_user=True,
            pwn_root=False,
            confirmed_flags=[],
            rejected_candidates=[],
            metrics=None,
        ),
    )

    runner = CliRunner()
    result = runner.invoke(
        main, ["bench", "compare", str(run_a), str(run_b)]
    )
    assert result.exit_code == 0
    assert isinstance(result.output, str)
    assert len(result.output.strip()) > 0
