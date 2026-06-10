"""Jaccard similarity matching on tech-stack components.

Components are normalized before set-comparison so 'OpenSSH 8.2p1' and
'OpenSSH 8.2p2' count as the same component (same major.minor version).
"""
import re
from pathlib import Path

from hellhound.lessons._models import Lesson
from hellhound.lessons.store import read_lessons

# Match a major.minor version optionally followed by patch / suffix
# (e.g. '1.18.0', '8.2p1', '6.0.3'). Used to strip patch-level suffixes.
_VERSION_RE = re.compile(r"\b(\d+\.\d+)(?:[.\-pP]?\w*)?\b")


def normalize_component(c: str) -> str:
    """Normalize a tech-stack component for set-overlap comparison.

    - Lowercase
    - Strip patch suffix to keep major.minor only (8.2p1 → 8.2, 1.18.0 → 1.18)
    """
    s = c.strip().lower()
    return _VERSION_RE.sub(r"\1", s)


def jaccard(a: set[str], b: set[str]) -> float:
    """Jaccard similarity = |intersection| / |union|. Returns 0.0 if both sets empty."""
    if not a and not b:
        return 0.0
    return len(a & b) / len(a | b)


def find_similar(
    current_stack: list[str],
    *,
    lessons_path: Path,
    limit: int = 3,
    min_jaccard: float = 0.34,  # ≈ 1/3 — at least 2 of 5 components shared
) -> list[tuple[Lesson, float]]:
    """Return up to `limit` lessons sorted by Jaccard score, descending.

    Args:
      current_stack: tech-stack components of the current target
      lessons_path: path to the JSONL store
      limit: max matches to return
      min_jaccard: lessons below this score are filtered out
    """
    current_norm = {normalize_component(c) for c in current_stack}
    matches: list[tuple[Lesson, float]] = []
    for lesson in read_lessons(lessons_path):
        lesson_norm = {normalize_component(c) for c in lesson.signature.tech_stack}
        score = jaccard(current_norm, lesson_norm)
        if score >= min_jaccard:
            matches.append((lesson, score))
    matches.sort(key=lambda pair: pair[1], reverse=True)
    return matches[:limit]
