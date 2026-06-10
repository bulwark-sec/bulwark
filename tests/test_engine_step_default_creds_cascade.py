"""Unit tests for default_creds_cascade — try common (user,pass) combos."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.default_creds_cascade import (
    _DEFAULT_COMBOS,
    _try_ssh,
    step_default_creds_cascade,
)
from hellhound.sandbox import ExecResult


def _ctx(args: dict[str, Any]) -> StepContext:
    """Create a test context with no mocked exec (for unit testing helpers)."""
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = "172.18.0.5"
    ctx = StepContext(
        sandbox=sandbox, vault=MagicMock(), scope=MagicMock(),
        audit=MagicMock(), args=args,
    )
    return ctx


def test_combos_loaded_with_at_least_30_entries() -> None:
    assert len(_DEFAULT_COMBOS) >= 30
    assert all("user" in c and "pass" in c and "services" in c for c in _DEFAULT_COMBOS)


def test_try_ssh_returns_credential_on_success() -> None:
    """sshpass exit 0 = login succeeded."""
    ctx = _ctx({})
    ctx.exec = MagicMock(return_value=ExecResult(stdout="uid=0(root)\n", stderr="", exit_code=0, truncated=False))  # type: ignore[method-assign]
    cred = _try_ssh(ctx, host="10.129.50.1", port=22, user="root", password="root")
    assert cred is not None
    assert cred["user"] == "root"
    assert cred["password"] == "root"
    assert cred["service"] == "ssh"


def test_try_ssh_returns_none_on_auth_failure() -> None:
    """sshpass non-zero exit = auth failed."""
    ctx = _ctx({})
    ctx.exec = MagicMock(return_value=ExecResult(stdout="", stderr="Permission denied", exit_code=5, truncated=False))  # type: ignore[method-assign]
    cred = _try_ssh(ctx, host="10.129.50.1", port=22, user="root", password="wrong")
    assert cred is None


def test_step_writes_credential_note_and_finding_on_hit() -> None:
    """A successful combo yields a Credential note + a Finding."""
    # Mock exec to return success for SSH (uid= in output indicates login worked)
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-005"
    ctx = _ctx({"target": "10.129.50.1", "service": "ssh", "port": 22})
    ctx.vault = vault
    # Make exec return success for ANY call (since we'll iterate through combos)
    ctx.exec = MagicMock(return_value=ExecResult(stdout="uid=0(root)\n", stderr="", exit_code=0, truncated=False))  # type: ignore[method-assign]

    result = step_default_creds_cascade(ctx)

    assert result.passed is True
    assert result.finding_id == "F-005"
    # Should write at least 2 notes: 1 credential + 1 finding
    paths = [c.kwargs["path"] for c in vault.write_note.call_args_list]
    assert any(p.startswith("creds/") for p in paths)
    assert any(p.startswith("findings/") for p in paths)


def test_step_returns_failed_when_no_combo_works() -> None:
    vault = MagicMock()
    ctx = _ctx({"target": "10.129.50.1", "service": "ssh", "port": 22})
    ctx.vault = vault
    # Make exec always return failure (exit code nonzero, no uid= in output)
    ctx.exec = MagicMock(return_value=ExecResult(stdout="", stderr="Permission denied", exit_code=5, truncated=False))  # type: ignore[method-assign]

    result = step_default_creds_cascade(ctx)
    assert result.passed is False
    msg_lower = result.message.lower()
    assert "tried" in msg_lower or "no combo" in msg_lower
