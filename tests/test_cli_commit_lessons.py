"""Tests for the commit-lessons CLI parser + ingester."""
from pathlib import Path

from hellhound.cli_commands.commit_lessons import (
    CommitLessonsResult,
    commit_lessons,
    parse_draft,
)
from hellhound.lessons import read_lessons

_DRAFT_VALID = """# Draft lessons — review before committing

```yaml
id: L-DRAFT-1
signature:
  tech_stack:
    - Jetty
    - pac4j-jwt 6.0.3
  ports: [22, 8080]
  outcome: user.txt + root.txt
key_steps:
  - JWT-alg-none-pac4j
  - SSH-CA-private-key
```

JWT alg=none bypass led to ROLE_ADMIN, then SSH CA abuse to root.

---

```yaml
id: L-DRAFT-2
signature:
  tech_stack:
    - vsftpd 3.0.3
    - OpenSSH 8.2p1
  ports: [21, 22, 80]
  outcome: user.txt + root.txt
key_steps:
  - PCAP-creds
  - capability-cap_setuid-python
```

PCAP-leaked FTP creds → SSH login → cap_setuid python → root.
"""

_DRAFT_INVALID_YAML = """# Draft lessons

```yaml
id: L-DRAFT-1
signature:
  tech_stack: not-a-list
  ports: 22, 8080
```

paragraph
"""

_DRAFT_REJECTED = """# Draft lessons

# REJECTED

```yaml
id: L-DRAFT-1
signature:
  tech_stack: [Jetty]
  ports: [8080]
  outcome: root
key_steps: [step-a]
```

bad chain.
"""


def test_parse_draft_extracts_two_yaml_blocks() -> None:
    blocks = parse_draft(_DRAFT_VALID)
    assert len(blocks) == 2
    assert blocks[0]["id"] == "L-DRAFT-1"
    assert "Jetty" in blocks[0]["signature"]["tech_stack"]
    assert blocks[1]["id"] == "L-DRAFT-2"


def test_parse_draft_skips_rejected_section() -> None:
    """A `# REJECTED` heading before a YAML block drops that block."""
    blocks = parse_draft(_DRAFT_REJECTED)
    assert blocks == []


def test_commit_lessons_writes_to_jsonl_with_sequential_ids(tmp_path: Path) -> None:
    eng_root = tmp_path / "eng"
    eng_root.mkdir()
    (eng_root / "draft-lessons.md").write_text(_DRAFT_VALID)
    lessons_path = tmp_path / "lessons.jsonl"

    result = commit_lessons(
        eng_root=eng_root,
        lessons_path=lessons_path,
        engagement_name="2026-05-10-htb-medium-pwn-v37",
    )

    assert isinstance(result, CommitLessonsResult)
    assert result.committed == 2
    assert result.errors == []
    lessons = read_lessons(lessons_path)
    assert [lesson.id for lesson in lessons] == ["L-001", "L-002"]
    assert lessons[0].engagement == "2026-05-10-htb-medium-pwn-v37"
    assert "Jetty" in lessons[0].signature.tech_stack


def test_commit_lessons_skips_invalid_yaml_with_error_report(tmp_path: Path) -> None:
    eng_root = tmp_path / "eng"
    eng_root.mkdir()
    (eng_root / "draft-lessons.md").write_text(_DRAFT_INVALID_YAML)
    lessons_path = tmp_path / "lessons.jsonl"

    result = commit_lessons(
        eng_root=eng_root, lessons_path=lessons_path, engagement_name="eng-x",
    )
    assert result.committed == 0
    assert len(result.errors) >= 1


def test_commit_lessons_missing_draft_returns_zero(tmp_path: Path) -> None:
    eng_root = tmp_path / "eng-empty"
    eng_root.mkdir()
    result = commit_lessons(
        eng_root=eng_root, lessons_path=tmp_path / "lessons.jsonl",
        engagement_name="eng-empty",
    )
    assert result.committed == 0


def test_commit_lessons_idempotent_extraction(tmp_path: Path) -> None:
    """Running twice on the same draft duplicates the entries (caller's
    responsibility to avoid). This documents the behavior — append-only."""
    eng_root = tmp_path / "eng"
    eng_root.mkdir()
    (eng_root / "draft-lessons.md").write_text(_DRAFT_VALID)
    lessons_path = tmp_path / "lessons.jsonl"

    commit_lessons(eng_root=eng_root, lessons_path=lessons_path, engagement_name="e")
    commit_lessons(eng_root=eng_root, lessons_path=lessons_path, engagement_name="e")

    lessons = read_lessons(lessons_path)
    # Second commit assigns L-003, L-004 (sequential, store is append-only)
    assert [lesson.id for lesson in lessons] == ["L-001", "L-002", "L-003", "L-004"]
