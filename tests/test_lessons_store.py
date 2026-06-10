"""Tests for the JSONL lessons store."""
from pathlib import Path

from hellhound.lessons import Lesson, LessonSignature
from hellhound.lessons.store import (
    DEFAULT_LESSONS_FILENAME,
    next_lesson_id,
    read_lessons,
    write_lesson,
)


def _sample_lesson(num: str = "001", eng: str = "engagement-x") -> Lesson:
    return Lesson(
        id=f"L-{num}",
        engagement=eng,
        signature=LessonSignature(
            tech_stack=("Jetty",), ports=(8080,), outcome="root",
        ),
        chain="placeholder chain",
        key_steps=("step-a",),
        ts="2026-05-10T17:30:00Z",
    )


def test_default_filename_is_lessons_jsonl() -> None:
    assert DEFAULT_LESSONS_FILENAME == "lessons.jsonl"


def test_read_returns_empty_list_when_file_missing(tmp_path: Path) -> None:
    """A fresh operator has no lessons.jsonl yet — return [], don't crash."""
    assert read_lessons(tmp_path / "lessons.jsonl") == []


def test_write_then_read_round_trip(tmp_path: Path) -> None:
    path = tmp_path / "lessons.jsonl"
    lesson = _sample_lesson()
    write_lesson(path, lesson)
    lessons = read_lessons(path)
    assert lessons == [lesson]


def test_write_appends_does_not_overwrite(tmp_path: Path) -> None:
    path = tmp_path / "lessons.jsonl"
    write_lesson(path, _sample_lesson("001"))
    write_lesson(path, _sample_lesson("002"))
    lessons = read_lessons(path)
    assert [lesson.id for lesson in lessons] == ["L-001", "L-002"]


def test_read_skips_corrupted_line(tmp_path: Path) -> None:
    """A corrupted/garbage line is skipped (with audit), not a fatal."""
    path = tmp_path / "lessons.jsonl"
    write_lesson(path, _sample_lesson("001"))
    # Append a malformed line manually
    with path.open("a") as f:
        f.write("not-json-at-all\n")
    write_lesson(path, _sample_lesson("002"))
    lessons = read_lessons(path)
    assert [lesson.id for lesson in lessons] == ["L-001", "L-002"]


def test_next_lesson_id_starts_at_001_for_empty_store(tmp_path: Path) -> None:
    assert next_lesson_id(tmp_path / "lessons.jsonl") == "L-001"


def test_next_lesson_id_increments_from_max(tmp_path: Path) -> None:
    path = tmp_path / "lessons.jsonl"
    write_lesson(path, _sample_lesson("001"))
    write_lesson(path, _sample_lesson("042"))
    assert next_lesson_id(path) == "L-043"
