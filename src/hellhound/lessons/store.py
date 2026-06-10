"""JSONL append-only store for cross-engagement lessons.

Concurrency: writes use fcntl.flock on the file handle so two engagements
ending simultaneously don't interleave records (rare but possible if
the operator runs parallel runs). Reads are unlocked — a partial last
line is tolerated by the corruption-skip in read_lessons.
"""
import json
import re
import warnings
from pathlib import Path

from hellhound._locking import exclusive_lock
from hellhound.lessons._models import Lesson

DEFAULT_LESSONS_FILENAME = "lessons.jsonl"

_ID_RE = re.compile(r"^L-(\d+)$")


def read_lessons(path: Path) -> list[Lesson]:
    """Read every well-formed Lesson from `path`. Missing file → empty list.

    Corrupted lines (bad JSON, missing fields, schema mismatch) are
    skipped with a UserWarning so the operator notices but the engagement
    isn't blocked.
    """
    if not path.exists():
        return []
    lessons: list[Lesson] = []
    with path.open(encoding="utf-8") as f:
        for lineno, raw in enumerate(f, start=1):
            line = raw.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                lessons.append(Lesson.from_dict(data))
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                warnings.warn(
                    f"skipping corrupted lesson at {path}:{lineno}: {exc}",
                    UserWarning,
                    stacklevel=2,
                )
    return lessons


def write_lesson(path: Path, lesson: Lesson) -> None:
    """Append `lesson` as one JSON line. Creates the file if missing.

    Uses fcntl.flock to serialize concurrent appends (two engagements
    ending at the same time would otherwise interleave bytes).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f, exclusive_lock(f):
        f.write(json.dumps(lesson.to_dict()) + "\n")
        f.flush()


def next_lesson_id(path: Path) -> str:
    """Return the next sequential L-NNN id (zero-padded to 3 digits)."""
    lessons = read_lessons(path)
    max_n = 0
    for lesson in lessons:
        m = _ID_RE.match(lesson.id)
        if m:
            max_n = max(max_n, int(m.group(1)))
    return f"L-{max_n + 1:03d}"
