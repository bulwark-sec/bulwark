"""Tests for BoxSpec + load_box_list."""
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from hellhound.bench.box_list import load_box_list


def _write_yaml(path: Path, data: dict[str, object]) -> Path:
    path.write_text(yaml.safe_dump(data))
    return path


def test_load_minimal_box(tmp_path: Path) -> None:
    p = _write_yaml(tmp_path / "list.yaml", {
        "boxes": [
            {"name": "logging", "ip": "10.129.53.88", "difficulty": "medium", "os": "windows"},
        ],
    })
    boxes = load_box_list(p)
    assert len(boxes) == 1
    assert boxes[0].name == "logging"
    assert boxes[0].ip == "10.129.53.88"
    assert boxes[0].difficulty == "medium"
    assert boxes[0].domain == ""
    assert boxes[0].profile == "loud"


def test_load_full_box(tmp_path: Path) -> None:
    p = _write_yaml(tmp_path / "list.yaml", {
        "boxes": [{
            "name": "forest", "ip": "10.129.53.10", "domain": "forest.htb",
            "difficulty": "easy", "os": "windows", "profile": "stealth",
            "notes": "needs VPN reset between attempts",
        }],
    })
    boxes = load_box_list(p)
    assert boxes[0].domain == "forest.htb"
    assert boxes[0].profile == "stealth"
    assert boxes[0].notes == "needs VPN reset between attempts"


def test_load_rejects_unknown_difficulty(tmp_path: Path) -> None:
    p = _write_yaml(tmp_path / "list.yaml", {
        "boxes": [{"name": "x", "ip": "1.1.1.1", "difficulty": "insane", "os": "linux"}],
    })
    with pytest.raises(ValidationError):
        load_box_list(p)


def test_load_rejects_empty_list(tmp_path: Path) -> None:
    p = _write_yaml(tmp_path / "list.yaml", {"boxes": []})
    with pytest.raises(ValueError, match="at least one box"):
        load_box_list(p)


def test_load_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_box_list(tmp_path / "does-not-exist.yaml")
