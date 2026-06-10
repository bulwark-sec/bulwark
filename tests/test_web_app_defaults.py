"""Defaults for `create_app` — must be user-writable, even when CWD is on
a read-only mount (e.g. the AppImage SquashFS sidecar)."""

from pathlib import Path

import pytest

from hellhound.web.api.app import create_app


def test_default_engagements_dir_uses_xdg_data_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """`engagements_dir` must default to $XDG_DATA_HOME/hellhound/engagements
    so the demo seed_demo_vault mkdir works even when CWD is read-only."""
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    app = create_app()
    expected = tmp_path / "hellhound" / "engagements"
    assert app.state.engagements_dir == expected


def test_default_bench_runs_dir_uses_xdg_data_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    app = create_app()
    expected = tmp_path / "hellhound" / "bench" / "runs"
    assert app.state.bench_runs_dir == expected


def test_default_falls_back_to_home_when_xdg_unset(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """No XDG_DATA_HOME → ~/.local/share/hellhound/. Critically must NOT
    depend on the CWD (which is read-only inside the AppImage)."""
    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.chdir("/")  # simulate AppImage's read-only CWD
    app = create_app()
    assert tmp_path in app.state.engagements_dir.parents
    assert "hellhound" in app.state.engagements_dir.parts
