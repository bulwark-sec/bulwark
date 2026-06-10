"""capture_failure — writes/updates vault/notes/tried/<intent>_<target>.md."""
from pathlib import Path
from typing import Any

import pytest

from hellhound.agent.failure_capture import capture_failure
from hellhound.vault.schema import TriedNote, parse_note
from hellhound.vault.store import Vault


@pytest.fixture
def tmp_vault(tmp_path: Path) -> Vault:
    """Empty Vault at a temp path with required subdirs."""
    root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (root / sub).mkdir(parents=True)
    (root / "INDEX.md").write_text("# Empty engagement\n")
    return Vault(root)


def _read_tried(vault: Vault, rel: str) -> tuple[TriedNote, str]:
    return parse_note((vault._resolve(rel)).read_text(), TriedNote)


def test_capture_writes_new_tried_note(tmp_vault: Vault) -> None:
    capture_failure(
        name="execute",
        args={"cmd": 'ldapsearch -x -H ldap://10.10.10.5 -b "DC=x" "(objectClass=user)"'},
        content="access denied",
        is_error=True,
        vault=tmp_vault,
        step=82,
    )

    files = list((tmp_vault.root / "notes" / "tried").glob("*.md"))
    assert len(files) == 1
    note, body = _read_tried(tmp_vault, f"notes/tried/{files[0].name}")
    assert note.target == "10.10.10.5"
    assert note.intent == "ldapsearch_user_enum"
    assert note.status == "failed"
    assert note.attempts == 1
    assert "step 82" in body


def test_capture_dedups_same_intent_target(tmp_vault: Vault) -> None:
    capture_failure(
        name="execute",
        args={"cmd": 'ldapsearch -x -H ldap://10.10.10.5 "(objectClass=user)"'},
        content="access denied",
        is_error=True,
        vault=tmp_vault,
        step=82,
    )
    capture_failure(
        name="execute",
        args={"cmd": 'ldapsearch -x -H ldap://10.10.10.5 "(objectClass=user)" sAMAccountName'},
        content="access denied",
        is_error=True,
        vault=tmp_vault,
        step=624,
    )

    files = list((tmp_vault.root / "notes" / "tried").glob("*.md"))
    assert len(files) == 1, "second attempt should update, not create new file"
    note, body = _read_tried(tmp_vault, f"notes/tried/{files[0].name}")
    assert note.attempts == 2
    assert "step 82" in body
    assert "step 624" in body


def test_capture_noop_on_success(tmp_vault: Vault) -> None:
    capture_failure(
        name="execute",
        args={"cmd": "ldapsearch -x -s base namingContexts"},
        content="dn:\nnamingContexts: DC=x,DC=y",
        is_error=False,
        vault=tmp_vault,
        step=10,
    )
    tried_dir = tmp_vault.root / "notes" / "tried"
    assert not tried_dir.exists() or not any(tried_dir.glob("*.md"))


def test_capture_noop_on_unclassified_tool(tmp_vault: Vault) -> None:
    capture_failure(
        name="write_note",
        args={"path": "findings/x.md"},
        content="ok",
        is_error=False,
        vault=tmp_vault,
        step=5,
    )
    tried_dir = tmp_vault.root / "notes" / "tried"
    assert not tried_dir.exists() or not any(tried_dir.glob("*.md"))


def test_capture_truncates_long_command_in_body(tmp_vault: Vault) -> None:
    long_cmd = "ldapsearch -x " + "-Q " * 100 + "10.10.10.5"
    capture_failure(
        name="execute",
        args={"cmd": long_cmd},
        content="access denied",
        is_error=True,
        vault=tmp_vault,
        step=1,
    )
    files = list((tmp_vault.root / "notes" / "tried").glob("*.md"))
    assert len(files) == 1
    body = files[0].read_text()
    for line in body.splitlines():
        # 80 cmd + 80 reason + framing should keep lines ≤ 240
        assert len(line) <= 240, f"line too long: {line!r}"


def test_capture_swallows_vault_write_errors(
    tmp_vault: Vault, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full")

    monkeypatch.setattr(tmp_vault, "write_note", _boom)
    monkeypatch.setattr(tmp_vault, "update_note", _boom)
    # Must not raise.
    capture_failure(
        name="hydra_brute",
        args={"target": "10.10.10.5", "service": "smb"},
        content="[WARNING] ALL passwords FAILED",
        is_error=False,
        vault=tmp_vault,
        step=358,
    )
