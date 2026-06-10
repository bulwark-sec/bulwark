"""Cross-engagement memory — past attack chains keyed by tech-stack signature.

Public API populated incrementally:
- Task 1 → Lesson, LessonSignature
- Task 2 → read_lessons, write_lesson, next_lesson_id, DEFAULT_LESSONS_FILENAME
- Task 3 → find_similar
- Task 4 → recall_past_attacks (registered as a tool)
- Task 6 → summarize_engagement_to_draft
"""
from hellhound.lessons._models import Lesson, LessonSignature
from hellhound.lessons.matcher import find_similar, normalize_component
from hellhound.lessons.store import (
    DEFAULT_LESSONS_FILENAME,
    next_lesson_id,
    read_lessons,
    write_lesson,
)
from hellhound.lessons.summarizer import (
    DRAFT_FILENAME,
    summarize_engagement_to_draft,
)

__all__ = [
    "DEFAULT_LESSONS_FILENAME",
    "DRAFT_FILENAME",
    "Lesson",
    "LessonSignature",
    "find_similar",
    "next_lesson_id",
    "normalize_component",
    "read_lessons",
    "summarize_engagement_to_draft",
    "write_lesson",
]
