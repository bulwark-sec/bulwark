"""Tests for BenchConfig pydantic model."""
from pathlib import Path

import pytest
from pydantic import ValidationError

from hellhound.bench.config import BenchConfig


def test_bench_config_defaults(tmp_path: Path) -> None:
    cfg = BenchConfig(list_path=tmp_path / "list.yaml", runs_root=tmp_path / "runs")
    assert cfg.budget_per_box == 2.0
    assert cfg.max_steps_per_box == 80
    assert cfg.pause_between_box_s == 30
    assert cfg.vpn_probe_timeout_s == 10


def test_bench_config_rejects_negative_budget(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        BenchConfig(
            list_path=tmp_path / "list.yaml",
            runs_root=tmp_path / "runs",
            budget_per_box=-1.0,
        )


def test_bench_config_rejects_zero_max_steps(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        BenchConfig(
            list_path=tmp_path / "list.yaml",
            runs_root=tmp_path / "runs",
            max_steps_per_box=0,
        )
