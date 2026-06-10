"""Tests for the cross-platform file lock helper."""
from pathlib import Path

from hellhound._locking import exclusive_lock


def test_lock_allows_write_inside(tmp_path: Path) -> None:
    p = tmp_path / "f.txt"
    with p.open("a", encoding="utf-8") as f, exclusive_lock(f):
        f.write("x")
    assert p.read_text(encoding="utf-8") == "x"


def test_lock_released_so_it_can_be_retaken(tmp_path: Path) -> None:
    p = tmp_path / "f.txt"
    for _ in range(3):
        with p.open("a", encoding="utf-8") as f, exclusive_lock(f):
            f.write("y")
    assert p.read_text(encoding="utf-8") == "yyy"


def test_lock_reraises_body_exception(tmp_path: Path) -> None:
    p = tmp_path / "f.txt"
    raised = False
    try:
        with p.open("a", encoding="utf-8") as f, exclusive_lock(f):
            f.write("z")
            raise ValueError("boom")
    except ValueError:
        raised = True
    assert raised
    # the write before the exception still landed, and the lock was released
    assert p.read_text(encoding="utf-8") == "z"
