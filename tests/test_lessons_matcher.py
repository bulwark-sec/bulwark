"""Tests for Jaccard similarity + tech-stack component normalization."""
from pathlib import Path

from hellhound.lessons import Lesson, LessonSignature
from hellhound.lessons.matcher import find_similar, normalize_component
from hellhound.lessons.store import write_lesson


def test_normalize_component_lowercases() -> None:
    assert normalize_component("Jetty") == "jetty"
    assert normalize_component("OpenSSH") == "openssh"


def test_normalize_component_strips_patch_version() -> None:
    """Versions are stripped to major.minor so 8.2p1 == 8.2p2 == 8.2."""
    assert normalize_component("OpenSSH 8.2p1") == "openssh 8.2"
    assert normalize_component("OpenSSH 8.2p2") == "openssh 8.2"
    assert normalize_component("nginx 1.18.0") == "nginx 1.18"
    assert normalize_component("pac4j-jwt 6.0.3") == "pac4j-jwt 6.0"


def test_normalize_component_keeps_unversioned() -> None:
    assert normalize_component("Ubuntu Linux") == "ubuntu linux"
    assert normalize_component("Jetty") == "jetty"


def _seed(path: Path, *lessons: Lesson) -> None:
    for lesson in lessons:
        write_lesson(path, lesson)


def _lesson(id_: str, stack: tuple[str, ...], outcome: str = "root") -> Lesson:
    return Lesson(
        id=id_, engagement=f"eng-{id_}",
        signature=LessonSignature(tech_stack=stack, ports=(80,), outcome=outcome),
        chain=f"chain for {id_}", key_steps=(f"step-{id_}",),
        ts="2026-01-01T00:00:00Z",
    )


def test_find_similar_returns_top_k_by_jaccard(tmp_path: Path) -> None:
    """Lessons are ranked by Jaccard against the current stack."""
    path = tmp_path / "lessons.jsonl"
    # Stack overlaps:
    #   L-001: 3/3 with current → Jaccard 1.0
    #   L-002: 2/3 → 0.5
    #   L-003: 0/3 → 0.0
    _seed(
        path,
        _lesson("L-001", ("Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1")),
        _lesson("L-002", ("Jetty", "OpenSSH 8.2p1", "nginx 1.18")),
        _lesson("L-003", ("apache 2.4", "PHP 7.4", "MySQL 5.7")),
    )
    matches = find_similar(
        ["Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"],
        lessons_path=path,
        limit=3,
    )
    assert len(matches) == 2  # L-003 below threshold
    assert matches[0][0].id == "L-001"
    assert matches[1][0].id == "L-002"
    assert matches[0][1] > matches[1][1]


def test_find_similar_filters_by_min_jaccard(tmp_path: Path) -> None:
    """Lessons below min_jaccard are dropped."""
    path = tmp_path / "lessons.jsonl"
    _seed(
        path,
        _lesson("L-001", ("Jetty", "pac4j-jwt 6.0.3")),
        _lesson("L-002", ("apache 2.4",)),  # Jaccard ~0.0 vs jetty stack
    )
    matches = find_similar(
        ["Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"],
        lessons_path=path, min_jaccard=0.34,
    )
    assert len(matches) == 1
    assert matches[0][0].id == "L-001"


def test_find_similar_empty_store_returns_empty(tmp_path: Path) -> None:
    matches = find_similar(["Jetty"], lessons_path=tmp_path / "lessons.jsonl")
    assert matches == []


def test_find_similar_normalizes_versions(tmp_path: Path) -> None:
    """A lesson with 'OpenSSH 8.2p1' matches a current stack with 'OpenSSH 8.2p2'."""
    path = tmp_path / "lessons.jsonl"
    _seed(path, _lesson("L-001", ("OpenSSH 8.2p1", "Jetty")))
    matches = find_similar(
        ["OpenSSH 8.2p2", "Jetty"], lessons_path=path,
    )
    assert len(matches) == 1
    # Both components match after normalization → Jaccard 1.0
    assert matches[0][1] == 1.0


def test_find_similar_respects_limit(tmp_path: Path) -> None:
    path = tmp_path / "lessons.jsonl"
    _seed(
        path,
        _lesson("L-001", ("Jetty",)),
        _lesson("L-002", ("Jetty",)),
        _lesson("L-003", ("Jetty",)),
        _lesson("L-004", ("Jetty",)),
    )
    matches = find_similar(["Jetty"], lessons_path=path, limit=2)
    assert len(matches) == 2
