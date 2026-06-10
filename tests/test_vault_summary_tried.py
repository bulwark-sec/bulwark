"""_build_vault_summary now counts notes/tried/* as 'tried' kind."""
import datetime
from pathlib import Path

from hellhound.agent.tools import _build_vault_summary
from hellhound.vault.schema import TriedNote
from hellhound.vault.store import Vault


def test_summary_tried_count_zero_when_dir_missing(tmp_vault: Path) -> None:
    """tmp_vault from conftest returns a Path; build a Vault inline."""
    vault = Vault(tmp_vault)
    summary = _build_vault_summary(vault)
    assert summary["counts"].get("tried", 0) == 0


def test_summary_tried_count_reflects_written_notes(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    note = TriedNote(
        target="10.10.10.5",
        intent="ldapsearch_user_enum",
        status="failed",
        last_attempt=datetime.datetime.now(datetime.UTC),
        attempts=1,
    )
    vault.write_note(
        "notes/tried/ldapsearch_user_enum_10.10.10.5.md", note, "body"
    )

    summary = _build_vault_summary(vault)
    assert summary["counts"]["tried"] == 1
