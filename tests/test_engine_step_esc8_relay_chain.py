"""Tests for esc8_relay_chain engine-step."""
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.esc8_relay_chain import run as esc8_run
from hellhound.guards import ScopeViolation


def _make_ctx(args: dict[str, object], *, scope_allowed: bool = True) -> StepContext:
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    vault = MagicMock()
    scope = MagicMock()
    if not scope_allowed:
        scope.check.side_effect = ScopeViolation("blocked")
    audit = MagicMock()
    return StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args=args, timeout_s=5,
    )


def test_esc8_target_dc_out_of_scope_rejected() -> None:
    ctx = _make_ctx({
        "target_dc": "1.2.3.4",
        "relay_target": "http://1.2.3.5/certsrv/certfnsh.asp",
        "listener_ip": "10.0.0.99",
        "domain": "logging.htb",
    }, scope_allowed=False)
    result = esc8_run(ctx)
    assert result.passed is False
    assert "scope" in result.message.lower()


def test_esc8_listener_ip_invalid_format_rejected() -> None:
    ctx = _make_ctx({
        "target_dc": "10.0.0.1",
        "relay_target": "http://10.0.0.1/certsrv/certfnsh.asp",
        "listener_ip": "not-an-ip",
        "domain": "logging.htb",
    })
    result = esc8_run(ctx)
    assert result.passed is False
    assert "listener_ip" in result.message


def test_esc8_self_coerce_rejected() -> None:
    ctx = _make_ctx({
        "target_dc": "10.0.0.99",
        "relay_target": "http://10.0.0.1/certsrv/certfnsh.asp",
        "listener_ip": "10.0.0.99",
        "domain": "logging.htb",
    })
    result = esc8_run(ctx)
    assert result.passed is False
    assert "self-coerce" in result.message


def test_esc8_loopback_relay_rejected() -> None:
    ctx = _make_ctx({
        "target_dc": "10.0.0.1",
        "relay_target": "http://127.0.0.1/certsrv/certfnsh.asp",
        "listener_ip": "10.0.0.99",
        "domain": "logging.htb",
    })
    result = esc8_run(ctx)
    assert result.passed is False
    assert "loopback" in result.message


def test_esc8_unknown_coerce_method_rejected() -> None:
    ctx = _make_ctx({
        "target_dc": "10.0.0.1",
        "relay_target": "http://10.0.0.1/certsrv/certfnsh.asp",
        "listener_ip": "10.0.0.99",
        "domain": "logging.htb",
        "coerce_method": "magic_wand",
    })
    result = esc8_run(ctx)
    assert result.passed is False
    assert "coerce_method" in result.message


def test_esc8_adcs_happy_path_writes_cred_and_finding() -> None:
    """When the listener log contains 'Saved certificate' and a PFX
    lands in the output dir, the step writes a Credential + Finding
    and returns passed=True with a next_hint."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    sandbox.execute.side_effect = [
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # spawn
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # coerce
        ExecResult(stdout="[*] Saved certificate in file /tmp/hellhound/relay/R1-out/DC01$.pfx\n",
                   exit_code=0, stderr="", truncated=False),             # poll 1
        ExecResult(stdout="DC01$.pfx\n", exit_code=0, stderr="", truncated=False),  # artifacts ls
        ExecResult(stdout="MIIKbase64pfxbytes==", exit_code=0, stderr="", truncated=False),  # cat pfx for b64
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # stop kill
    ]
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-042"
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",       # injected for deterministic test
            "_poll_interval_s": 0.0,    # don't actually sleep
        },
        timeout_s=5,
    )
    result = esc8_run(ctx)

    assert result.passed is True
    assert result.finding_id == "F-042"
    assert "certipy" in (result.next_hint or "")

    cred_calls = [c for c in vault.write_note.call_args_list
                  if c.kwargs.get("path", "").startswith("creds/")]
    finding_calls = [c for c in vault.write_note.call_args_list
                     if c.kwargs.get("path", "").startswith("findings/")]
    assert len(cred_calls) == 1
    assert len(finding_calls) == 1

    cred_fm = cred_calls[0].kwargs["model"]
    assert cred_fm.username == "DC01$"
    assert cred_fm.source == "ntlm-relay"
    assert cred_fm.hash.startswith("MIIK")

    finding_fm = finding_calls[0].kwargs["model"]
    assert finding_fm.id == "F-042"
    assert finding_fm.status == "confirmed"
    assert finding_fm.cvss == 9.8
    assert finding_fm.host == "10.10.10.10"


def test_esc8_ldaps_happy_path_logs_added_user() -> None:
    """LDAPS mode: success marker is the 'added to group Domain Admins'
    log line. No file artifact required; the artifact IS the LDAP write."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    sandbox.execute.side_effect = [
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # spawn
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # coerce
        ExecResult(stdout="[*] User temp added to group Domain Admins\n",
                   exit_code=0, stderr="", truncated=False),  # poll
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # artifacts ls (empty)
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # stop
    ]
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-043"
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "ldaps://10.10.10.10",
            "mode": "ldaps",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",
            "_poll_interval_s": 0.0,
        },
        timeout_s=5,
    )
    result = esc8_run(ctx)

    assert result.passed is True
    assert result.finding_id == "F-043"
    cred_calls = [c for c in vault.write_note.call_args_list
                  if c.kwargs.get("path", "").startswith("creds/")]
    finding_calls = [c for c in vault.write_note.call_args_list
                     if c.kwargs.get("path", "").startswith("findings/")]
    assert len(cred_calls) == 1
    assert len(finding_calls) == 1
    cred_fm = cred_calls[0].kwargs["model"]
    assert cred_fm.username == "temp"
    assert cred_fm.source == "ntlm-relay"
    assert cred_fm.hash  # placeholder marker so completeness passes


def test_esc8_smb_happy_path_dumps_secrets() -> None:
    """SMB mode: success marker is 'Dumping SAM hashes'. Artifact is the
    .secrets file in the output dir; cred username is local Administrator."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    sandbox.execute.side_effect = [
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # spawn
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # coerce
        ExecResult(stdout="[*] Authenticated against 10.10.10.20 as a local administrator\n"
                          "[*] Dumping SAM hashes for host: 10.10.10.20\n",
                   exit_code=0, stderr="", truncated=False),             # poll
        ExecResult(stdout="WIN-DC01.secrets\n", exit_code=0, stderr="", truncated=False),  # ls
        ExecResult(stdout="Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\n",
                   exit_code=0, stderr="", truncated=False),             # cat secrets
        ExecResult(stdout="", exit_code=0, stderr="", truncated=False),  # stop
    ]
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-044"
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "smb://10.10.10.20",
            "mode": "smb",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",
            "_poll_interval_s": 0.0,
        },
        timeout_s=5,
    )
    result = esc8_run(ctx)

    assert result.passed is True
    assert result.finding_id == "F-044"
    cred_calls = [c for c in vault.write_note.call_args_list
                  if c.kwargs.get("path", "").startswith("creds/")]
    finding_calls = [c for c in vault.write_note.call_args_list
                     if c.kwargs.get("path", "").startswith("findings/")]
    assert len(cred_calls) == 1
    assert len(finding_calls) == 1
    cred_fm = cred_calls[0].kwargs["model"]
    assert cred_fm.username == "Administrator"
    assert "aad3b435b51404eeaad3b435b51404ee" in (cred_fm.hash or "")
    assert cred_fm.source == "ntlm-relay"


def test_esc8_failure_logon_failure_returns_classified_reason() -> None:
    """When the log contains STATUS_LOGON_FAILURE, message names that reason."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    call_count = [0]

    def execute_side_effect(cmd: str) -> ExecResult:
        call_count[0] += 1
        if call_count[0] == 1 or call_count[0] == 2:  # spawn
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)
        elif call_count[0] <= 5:  # polls with the marker
            return ExecResult(stdout="[!] STATUS_LOGON_FAILURE rejected\n",
                            exit_code=0, stderr="", truncated=False)
        else:  # stop
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)

    sandbox.execute.side_effect = execute_side_effect
    vault = MagicMock()
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",
            "_poll_interval_s": 0.1,
            # esc8_run reads the relay poll window from args["timeout_s"]
            # (LLM-facing, default 90s) — keep it tiny so the failure-path
            # poll loop gives up fast instead of spinning the full default.
            "timeout_s": 1,
        },
        timeout_s=1,
    )
    result = esc8_run(ctx)
    assert result.passed is False
    assert "auth_logon_failure" in result.message
    assert result.next_hint is not None


def test_esc8_failure_no_inbound_auth_when_log_silent() -> None:
    """No log output at all → reason='no_inbound_auth'."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    call_count = [0]

    def execute_side_effect(cmd: str) -> ExecResult:
        call_count[0] += 1
        if call_count[0] == 1 or call_count[0] == 2:  # spawn
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)
        else:  # all subsequent calls (polls + stop)
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)

    sandbox.execute.side_effect = execute_side_effect
    vault = MagicMock()
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",
            "_poll_interval_s": 0.1,
            # esc8_run reads the relay poll window from args["timeout_s"]
            # (LLM-facing, default 90s) — keep it tiny so the failure-path
            # poll loop gives up fast instead of spinning the full default.
            "timeout_s": 1,
        },
        timeout_s=1,
    )
    result = esc8_run(ctx)
    assert result.passed is False
    assert "no_inbound_auth" in result.message
    assert result.next_hint is not None


def test_esc8_failure_port_in_use_classified() -> None:
    """'Address already in use' in log → reason='port_in_use'."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    call_count = [0]

    def execute_side_effect(cmd: str) -> ExecResult:
        call_count[0] += 1
        if call_count[0] == 1 or call_count[0] == 2:  # spawn
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)
        elif call_count[0] <= 5:  # polls with the marker
            return ExecResult(stdout="[!] [Errno 98] Address already in use\n",
                            exit_code=0, stderr="", truncated=False)
        else:  # stop
            return ExecResult(stdout="", exit_code=0, stderr="", truncated=False)

    sandbox.execute.side_effect = execute_side_effect
    vault = MagicMock()
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "R1",
            "_poll_interval_s": 0.1,
            # esc8_run reads the relay poll window from args["timeout_s"]
            # (LLM-facing, default 90s) — keep it tiny so the failure-path
            # poll loop gives up fast instead of spinning the full default.
            "timeout_s": 1,
        },
        timeout_s=1,
    )
    result = esc8_run(ctx)
    assert result.passed is False
    assert "port_in_use" in result.message
    assert result.next_hint is not None


def test_esc8_listener_id_path_traversal_blocked() -> None:
    """An LLM-supplied _listener_id with path-traversal chars must be slugged."""
    from hellhound.sandbox import ExecResult
    sandbox = MagicMock()
    sandbox._relay_listeners = {}
    # Use return_value so the poll loop can call execute arbitrarily many
    # times during the (short) timeout window without exhausting a side_effect list.
    sandbox.execute.return_value = ExecResult(
        stdout="", exit_code=0, stderr="", truncated=False,
    )
    vault = MagicMock()
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=audit,
        args={
            "target_dc": "10.10.10.10",
            "relay_target": "http://10.10.10.11/certsrv/certfnsh.asp",
            "listener_ip": "10.10.10.99",
            "domain": "logging.htb",
            "_listener_id": "../../../etc/passwd",
            "_poll_interval_s": 0.0,
            # see note above — args["timeout_s"] is the real poll window.
            "timeout_s": 1,
        },
        timeout_s=1,
    )
    esc8_run(ctx)
    spawn_cmds = [c.args[0] for c in sandbox.execute.call_args_list
                  if isinstance(c.args[0], str) and "ntlmrelayx" in c.args[0]]
    assert spawn_cmds, "no spawn command found"
    # The path traversal characters must not survive into the spawn command.
    assert "../" not in spawn_cmds[0]
    assert "/etc/passwd" not in spawn_cmds[0]
