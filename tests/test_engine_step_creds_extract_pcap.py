"""Unit tests for creds_extract_pcap — parse PCAPs for plaintext creds."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.creds_extract_pcap import step_creds_extract_pcap
from hellhound.sandbox import ExecResult


def _ctx(stdout: str, args: dict[str, Any]) -> StepContext:
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.execute = MagicMock(return_value=ExecResult(stdout=stdout, stderr="", exit_code=0, truncated=False))
    ctx = StepContext(sandbox=sandbox, vault=MagicMock(), scope=MagicMock(), audit=MagicMock(), args=args)
    ctx.exec = lambda cmd, **kw: sandbox.execute(cmd)  # type: ignore[method-assign]
    return ctx


def test_extracts_ftp_user_pass_pair() -> None:
    """Tshark output containing 'USER alice' + 'PASS hunter2' yields a Credential."""
    tshark_output = (
        "0.000   1 10.0.0.10 -> 10.0.0.20 FTP USER alice\n"
        "0.123   2 10.0.0.10 -> 10.0.0.20 FTP PASS hunter2\n"
    )
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-009"
    ctx = _ctx(tshark_output, {"pcap_path": "/tmp/cap.pcap"})
    ctx.vault = vault

    result = step_creds_extract_pcap(ctx)

    assert result.passed is True
    assert result.finding_id == "F-009"
    cred_paths = [c.kwargs["path"] for c in vault.write_note.call_args_list if c.kwargs["path"].startswith("creds/")]
    assert len(cred_paths) >= 1
    body_args = [c.kwargs["body"] for c in vault.write_note.call_args_list]
    assert any("alice" in b and "hunter2" in b for b in body_args)


def test_extracts_http_basic_auth_credential() -> None:
    """HTTP Basic Authorization header decoded into user/pass."""
    # tshark outputs the base64 — engine should decode 'YWRtaW46c2VjcmV0' = admin:secret
    tshark_output = "Authorization: Basic YWRtaW46c2VjcmV0\n"
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-010"
    ctx = _ctx(tshark_output, {"pcap_path": "/tmp/cap.pcap"})
    ctx.vault = vault
    result = step_creds_extract_pcap(ctx)
    assert result.passed is True
    body_args = [c.kwargs["body"] for c in vault.write_note.call_args_list]
    assert any("admin" in b and "secret" in b for b in body_args)


def test_returns_failed_when_no_creds_found() -> None:
    """Empty tshark output returns passed=False."""
    ctx = _ctx("", {"pcap_path": "/tmp/empty.pcap"})
    result = step_creds_extract_pcap(ctx)
    assert result.passed is False
