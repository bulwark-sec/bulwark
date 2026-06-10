"""End-to-end: esc8_relay_chain writes Credential + Finding to a real Vault."""
from pathlib import Path
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.esc8_relay_chain import run as esc8_run
from hellhound.sandbox import ExecResult
from hellhound.vault import Credential, Finding, Vault


def test_esc8_e2e_adcs_persists_to_disk(tmp_path: Path) -> None:
    """Real Vault on tmp_path, fake Sandbox. After a successful ADCS run
    we should be able to read back the Credential + Finding from disk."""
    vault = Vault(tmp_path)
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    sandbox.execute.side_effect = [
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # spawn
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # coerce
        ExecResult(stdout="[*] Saved certificate in file /tmp/hellhound/relay/E2E-out/DC01$.pfx\n",
                   exit_code=0, stderr="", truncated=False),             # poll
        ExecResult(stdout="DC01$.pfx\n", exit_code=0, stderr="", truncated=False),  # ls
        ExecResult(stdout="MIIKfakepfxbytes==", exit_code=0, stderr="", truncated=False),  # cat
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # stop
    ]
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "E2E",
            "_poll_interval_s": 0.0,
        },
        timeout_s=5,
    )
    result = esc8_run(ctx)
    assert result.passed is True
    finding_id = result.finding_id
    assert finding_id is not None

    # Read back the credential note from disk
    creds_dir = tmp_path / "creds"
    cred_files = list(creds_dir.glob("*.md"))
    assert len(cred_files) == 1, f"expected one cred file, found {cred_files}"
    cred_obj, cred_body = vault.read_note(f"creds/{cred_files[0].name}", Credential)
    assert cred_obj.source == "ntlm-relay"
    assert cred_obj.username == "DC01$"
    assert cred_obj.hash is not None
    assert cred_obj.hash.startswith("MIIK")
    assert "ESC8 NTLM relay" in cred_body
    assert "certipy auth -pfx" in cred_body

    # Read back the finding note
    findings_dir = tmp_path / "findings"
    finding_files = list(findings_dir.glob(f"{finding_id}-*.md"))
    assert len(finding_files) == 1
    finding_obj, _ = vault.read_note(
        f"findings/{finding_files[0].name}", Finding
    )
    assert finding_obj.id == finding_id
    assert finding_obj.status == "confirmed"
    assert finding_obj.cvss == 9.8
    assert finding_obj.host == "10.10.10.10"
    assert finding_obj.cwe == "CWE-294"
    assert len(finding_obj.evidence) == 2
