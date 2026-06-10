"""Tests for Lesson + LessonSignature dataclasses."""
import json

from hellhound.lessons._models import Lesson, LessonSignature


def test_lesson_signature_holds_stack_ports_outcome() -> None:
    sig = LessonSignature(
        tech_stack=("Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1"),
        ports=(22, 8080),
        outcome="user.txt + root.txt",
    )
    assert sig.tech_stack == ("Jetty", "pac4j-jwt 6.0.3", "OpenSSH 8.2p1")
    assert sig.ports == (22, 8080)
    assert sig.outcome == "user.txt + root.txt"


def test_lesson_carries_id_engagement_signature_chain_steps_ts() -> None:
    sig = LessonSignature(
        tech_stack=("Jetty",), ports=(8080,), outcome="root",
    )
    lesson = Lesson(
        id="L-001",
        engagement="2026-05-10-htb-medium-pwn-v37",
        signature=sig,
        chain="JWT alg=none → secret leak → SSH CA → root",
        key_steps=("JWT-alg-none-pac4j", "SSH-CA-private-key"),
        ts="2026-05-10T17:30:00Z",
    )
    assert lesson.id == "L-001"
    assert lesson.signature is sig
    assert lesson.key_steps == ("JWT-alg-none-pac4j", "SSH-CA-private-key")


def test_lesson_round_trips_through_json() -> None:
    """JSONL serialization: Lesson → dict → json.dumps → json.loads → Lesson."""
    lesson = Lesson(
        id="L-002",
        engagement="2026-05-08-htb-easy-pwn-v363",
        signature=LessonSignature(
            tech_stack=("vsftpd 3.0.3", "OpenSSH 8.2p1", "Gunicorn"),
            ports=(21, 22, 80),
            outcome="user.txt + root.txt",
        ),
        chain="PCAP creds → SSH login → cap_setuid python → root",
        key_steps=("PCAP-leak-FTP-creds", "capability-cap_setuid-python"),
        ts="2026-05-08T14:00:00Z",
    )
    encoded = json.dumps(lesson.to_dict())
    decoded_dict = json.loads(encoded)
    restored = Lesson.from_dict(decoded_dict)
    assert restored == lesson
