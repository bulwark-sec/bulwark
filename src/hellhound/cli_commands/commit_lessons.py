"""`hellhound commit-lessons <engagement>` — parse draft-lessons.md
and append each block to engagements/lessons.jsonl.

Operator workflow: open <eng>/draft-lessons.md after a session ends,
edit/reject/approve each YAML block, save, then run this command to
ingest. Sequential L-NNN ids are assigned at commit time.
"""
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from hellhound.lessons import (
    DRAFT_FILENAME,
    Lesson,
    LessonSignature,
    next_lesson_id,
    write_lesson,
)

_YAML_BLOCK_RE = re.compile(r"```yaml\n(.*?)```", re.DOTALL)
_REJECTED_MARKER = "# REJECTED"


@dataclass
class CommitLessonsResult:
    committed: int = 0
    errors: list[str] = field(default_factory=list)


def parse_draft(text: str) -> list[dict[str, Any]]:
    """Extract YAML blocks from a draft-lessons.md, skipping any that
    appear AFTER a `# REJECTED` heading (which marks all subsequent
    blocks as not for commit).

    Returns a list of parsed dicts in document order.
    """
    blocks: list[dict[str, Any]] = []
    rejected_pos = text.find(_REJECTED_MARKER)
    scan_text = text if rejected_pos == -1 else text[:rejected_pos]

    for match in _YAML_BLOCK_RE.finditer(scan_text):
        try:
            data = yaml.safe_load(match.group(1))
        except yaml.YAMLError:
            continue
        if isinstance(data, dict):
            blocks.append(data)
    return blocks


def _validate_block(block: dict[str, Any]) -> str | None:
    """Return None if the block is valid, else an error string."""
    sig = block.get("signature")
    if not isinstance(sig, dict):
        return "missing or non-dict 'signature'"
    stack = sig.get("tech_stack")
    if not isinstance(stack, list) or not all(isinstance(s, str) for s in stack):
        return "signature.tech_stack must be list[str]"
    ports = sig.get("ports")
    if not isinstance(ports, list) or not all(isinstance(p, int) for p in ports):
        return "signature.ports must be list[int]"
    if not isinstance(sig.get("outcome"), str):
        return "signature.outcome must be a string"
    return None


def _extract_chain_for_block(text: str, block: dict[str, Any]) -> str:
    """Pull the paragraph immediately following the YAML block."""
    block_id = block.get("id", "")
    if not block_id:
        return ""
    pattern = (
        rf"id:\s*{re.escape(str(block_id))}\s.*?```\s*\n(.*?)"
        r"(?:\n---|\n```yaml|\Z)"
    )
    m = re.search(pattern, text, re.DOTALL)
    if not m:
        return ""
    return m.group(1).strip()


def _block_to_lesson(
    block: dict[str, Any],
    *,
    lesson_id: str,
    engagement_name: str,
    chain: str,
) -> Lesson:
    sig = block.get("signature", {})
    return Lesson(
        id=lesson_id,
        engagement=engagement_name,
        signature=LessonSignature(
            tech_stack=tuple(sig.get("tech_stack") or []),
            ports=tuple(sig.get("ports") or []),
            outcome=str(sig.get("outcome") or ""),
        ),
        chain=chain,
        key_steps=tuple(block.get("key_steps") or []),
        ts=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


def commit_lessons(
    *,
    eng_root: Path,
    lessons_path: Path,
    engagement_name: str,
) -> CommitLessonsResult:
    """Ingest draft-lessons.md from `eng_root` into `lessons_path`.

    For each valid YAML block in the draft:
      - Validate shape (signature/tech_stack/ports/outcome)
      - Extract the chain narrative paragraph following the block
      - Assign next sequential L-NNN id
      - Append to lessons_path
    """
    result = CommitLessonsResult()
    draft = eng_root / DRAFT_FILENAME
    if not draft.exists():
        return result

    text = draft.read_text(encoding="utf-8")
    blocks = parse_draft(text)
    for block in blocks:
        err = _validate_block(block)
        if err is not None:
            result.errors.append(f"{block.get('id', '?')}: {err}")
            continue
        chain = _extract_chain_for_block(text, block)
        lesson_id = next_lesson_id(lessons_path)
        lesson = _block_to_lesson(
            block, lesson_id=lesson_id,
            engagement_name=engagement_name, chain=chain,
        )
        write_lesson(lessons_path, lesson)
        result.committed += 1

    return result
