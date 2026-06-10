"""TriedNote frontmatter — capture of failed tool attempts."""
import datetime

import pytest
from pydantic import ValidationError

from hellhound.vault.schema import TriedNote, parse_note, serialize_note


def test_tried_note_round_trip_yaml() -> None:
    note = TriedNote(
        target="10.10.10.5",
        intent="ldap_user_enum",
        status="failed",
        last_attempt=datetime.datetime(2026, 5, 11, 17, 23, 0, tzinfo=datetime.UTC),
        attempts=2,
    )
    body = "Tried at step 82 — access denied.\n"
    text = serialize_note(note, body)
    restored, restored_body = parse_note(text, TriedNote)
    assert restored == note
    assert restored_body.strip() == body.strip()


def test_tried_note_status_literal_rejects_invalid() -> None:
    with pytest.raises(ValidationError):
        TriedNote(
            target="x",
            intent="y",
            status="weird",  # type: ignore[arg-type]
            last_attempt=datetime.datetime.now(datetime.UTC),
            attempts=1,
        )


def test_tried_note_attempts_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        TriedNote(
            target="x",
            intent="y",
            status="failed",
            last_attempt=datetime.datetime.now(datetime.UTC),
            attempts=0,
        )
