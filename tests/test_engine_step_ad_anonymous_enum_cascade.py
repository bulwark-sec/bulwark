"""Unit tests for ad_anonymous_enum_cascade — exhaustive AD anonymous recon.

The cascade probes nxc/smbclient/ldapsearch/impacket-GetNPUsers/certipy in
a single tool call. Tests use realistic sample outputs captured from real
runs (anonymized).
"""
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.ad_anonymous_enum_cascade import (
    _parse_certipy_find_output,
    _parse_nxc_rid_brute,
    _parse_nxc_shares,
    _parse_smbclient_list,
    _parse_smbclient_share_listing,
    step_ad_anonymous_enum_cascade,
)
from hellhound.sandbox import ExecResult

# Realistic sample outputs (anonymized from real engagements).

_NXC_SHARES_OUTPUT = """\
SMB         10.10.10.1      445    DC01             [*] Windows Server 2019 Build 17763 x64 (name:DC01) (domain:logging.htb) (signing:True) (SMBv1:False)
SMB         10.10.10.1      445    DC01             [+] logging.htb\\:
SMB         10.10.10.1      445    DC01             [*] Enumerated shares
SMB         10.10.10.1      445    DC01             Share           Permissions     Remark
SMB         10.10.10.1      445    DC01             -----           -----------     ------
SMB         10.10.10.1      445    DC01             ADMIN$                          Remote Admin
SMB         10.10.10.1      445    DC01             C$                              Default share
SMB         10.10.10.1      445    DC01             IPC$            READ            Remote IPC
SMB         10.10.10.1      445    DC01             NETLOGON                        Logon server share
SMB         10.10.10.1      445    DC01             SYSVOL                          Logon server share
SMB         10.10.10.1      445    DC01             UpdateServicesPackages  READ
SMB         10.10.10.1      445    DC01             WsusContent             READ
"""

_NXC_RID_BRUTE_OUTPUT = """\
SMB         10.10.10.1      445    DC01             [+] Brute forcing RIDs
SMB         10.10.10.1      445    DC01             498: LOGGING\\Enterprise Read-only Domain Controllers (SidTypeGroup)
SMB         10.10.10.1      445    DC01             500: LOGGING\\Administrator (SidTypeUser)
SMB         10.10.10.1      445    DC01             501: LOGGING\\Guest (SidTypeUser)
SMB         10.10.10.1      445    DC01             502: LOGGING\\krbtgt (SidTypeUser)
SMB         10.10.10.1      445    DC01             512: LOGGING\\Domain Admins (SidTypeGroup)
SMB         10.10.10.1      445    DC01             1103: LOGGING\\svc_wsus (SidTypeUser)
SMB         10.10.10.1      445    DC01             1108: LOGGING\\jbeckett (SidTypeUser)
"""

_SMBCLIENT_LIST_OUTPUT = """\

\tSharename       Type      Comment
\t---------       ----      -------
\tADMIN$          Disk      Remote Admin
\tC$              Disk      Default share
\tIPC$            IPC       Remote IPC
\tNETLOGON        Disk      Logon server share
\tSYSVOL          Disk      Logon server share
\tUpdateServicesPackages Disk
\tWsusContent     Disk
SMB1 disabled -- no workgroup available
"""

_SMBCLIENT_SHARE_RECURSE_OUTPUT = """\
Try "help" to get a list of possible commands.
smb: \\> recurse
smb: \\> ls
  .                                   D        0  Mon May 10 18:00:00 2026
  ..                                  D        0  Mon May 10 18:00:00 2026
  configure-wsus.ps1                  A     4587  Tue Mar 12 09:14:22 2026
  notes.txt                           A      213  Mon May 10 18:00:00 2026
  scripts                             D        0  Mon May 10 18:00:00 2026
\\scripts
  install-update.bat                  A     1024  Mon May 10 18:00:00 2026

\t\t12345 blocks of size 4096. 8000 blocks available
smb: \\> quit
"""

_CERTIPY_FIND_OUTPUT = """\
Certipy v5.0.4 - by Oliver Lyak (ly4k)

[*] Finding certificate templates
[*] Found 12 certificate templates
[*] Finding certificate authorities
[*] Found 1 certificate authority

Certificate Authorities
  0
    CA Name                             : logging-DC01-CA
    DNS Name                            : DC01.logging.htb
    Certificate Subject                 : CN=logging-DC01-CA, DC=logging, DC=htb

Certificate Templates
  3
    Template Name                       : LoggingUserAuth
    Display Name                        : Logging User Authentication
    Certificate Authorities             : logging-DC01-CA
    Enabled                             : True
    Client Authentication               : True
    Enrollee Supplies Subject           : True
    Requires Manager Approval           : False
    Permissions
      Enrollment Permissions
        Enrollment Rights               : LOGGING.HTB\\Authenticated Users
    [!] Vulnerabilities
      ESC1                              : 'Authenticated Users' can enroll, enrollee supplies subject and template has client authentication EKU
"""

_NXC_TOOL_MISSING = """\
/bin/bash: line 1: nxc: command not found
"""


def _ctx(args: dict[str, Any] | None = None) -> StepContext:
    """Test context with mocked sandbox / vault / scope / audit."""
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    ctx = StepContext(
        sandbox=sandbox, vault=MagicMock(), scope=MagicMock(),
        audit=MagicMock(), args=args or {},
    )
    return ctx


# --- Parser unit tests ------------------------------------------------


def test_parse_nxc_shares_extracts_readable_anonymous_shares() -> None:
    """Parser pulls share names + READ permission flag."""
    shares = _parse_nxc_shares(_NXC_SHARES_OUTPUT)
    by_name = {s["name"]: s for s in shares}
    assert "UpdateServicesPackages" in by_name
    assert by_name["UpdateServicesPackages"]["readable"] is True
    assert by_name["WsusContent"]["readable"] is True
    assert by_name["IPC$"]["readable"] is True
    # ADMIN$ and C$ are listed but no READ permission flag
    assert by_name["ADMIN$"]["readable"] is False


def test_parse_nxc_shares_empty_on_tool_missing() -> None:
    assert _parse_nxc_shares(_NXC_TOOL_MISSING) == []


def test_parse_nxc_rid_brute_extracts_user_accounts_only() -> None:
    """Filter to SidTypeUser entries, drop groups."""
    users = _parse_nxc_rid_brute(_NXC_RID_BRUTE_OUTPUT)
    names = {u["name"] for u in users}
    assert "Administrator" in names
    assert "Guest" in names
    assert "krbtgt" in names
    assert "svc_wsus" in names
    assert "jbeckett" in names
    # Groups should not appear as users
    assert "Enterprise Read-only Domain Controllers" not in names
    assert "Domain Admins" not in names
    # Domain stripped
    for u in users:
        assert "\\" not in u["name"]


def test_parse_smbclient_list_extracts_share_names() -> None:
    """Parser pulls share names from smbclient -L output."""
    shares = _parse_smbclient_list(_SMBCLIENT_LIST_OUTPUT)
    assert "ADMIN$" in shares
    assert "UpdateServicesPackages" in shares
    assert "WsusContent" in shares
    assert "IPC$" in shares
    # Header / footer junk should be filtered
    assert "Sharename" not in shares
    assert "---------" not in shares


def test_parse_smbclient_list_filters_smb1_fallback_messages() -> None:
    """smbclient -L on a Windows DC with SMB1 disabled emits trailing junk:
        Reconnecting with SMB1 for workgroup listing.
        Unable to connect with SMB1 -- no workgroup available
    These must not be misread as share names. Reproduces a real bug from
    cycle 5 against logging.htb where the parser returned ['Reconnecting',
    'Unable'] as readable shares."""
    # Real capture from `docker run hellhound/kali smbclient -N -L //10.129.245.130`
    # against logging.htb in cycle 5 — note the junk lines have NO leading whitespace
    # while share rows always do (tab-indented). The empty share list case is the
    # one that triggered the cycle-5 misparse.
    out_with_smb1_junk = """do_connect: Connection failed (...)
Anonymous login successful

\tSharename       Type      Comment
\t---------       ----      -------
\tADMIN$          Disk      Remote Admin
\tIPC$            IPC       Remote IPC
\tWsusContent     Disk
Reconnecting with SMB1 for workgroup listing.
Unable to connect with SMB1 -- no workgroup available
"""
    shares = _parse_smbclient_list(out_with_smb1_junk)
    assert "Reconnecting" not in shares
    assert "Unable" not in shares
    assert "ADMIN$" in shares
    assert "WsusContent" in shares


def test_parse_smbclient_share_listing_extracts_filenames() -> None:
    """Parser pulls regular files (skipping . and ..) from recurse;ls output."""
    files = _parse_smbclient_share_listing(_SMBCLIENT_SHARE_RECURSE_OUTPUT)
    names = {f["name"] for f in files}
    assert "configure-wsus.ps1" in names
    assert "notes.txt" in names
    assert "install-update.bat" in names
    # Directories . / .. should be filtered
    assert "." not in names
    assert ".." not in names


def test_parse_certipy_find_extracts_esc_vulnerabilities() -> None:
    """Parser surfaces template name + ESC# vulnerability tag."""
    findings = _parse_certipy_find_output(_CERTIPY_FIND_OUTPUT)
    assert len(findings) == 1
    assert findings[0]["template"] == "LoggingUserAuth"
    assert findings[0]["esc"] == "ESC1"
    assert findings[0]["ca"] == "logging-DC01-CA"


def test_parse_certipy_find_empty_when_no_esc_markers() -> None:
    """No ESC# markers in output → no vulnerabilities returned."""
    clean = "Certipy v5.0.4\n[*] Found 0 vulnerable templates\n"
    assert _parse_certipy_find_output(clean) == []


# --- Cascade orchestration tests ---------------------------------------


def test_cascade_returns_failed_without_target() -> None:
    ctx = _ctx({})
    result = step_ad_anonymous_enum_cascade(ctx)
    assert result.passed is False
    assert "target" in result.message.lower()


def test_cascade_writes_finding_for_readable_anonymous_share(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """When nxc reports a readable non-default share, a Finding is written."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-005"
    ctx = _ctx({"target": "10.10.10.1", "domain": "logging.htb"})
    ctx.vault = vault

    def fake_exec(cmd: str, *, timeout: int | None = None) -> ExecResult:
        if "nxc smb" in cmd and "--shares" in cmd:
            return ExecResult(stdout=_NXC_SHARES_OUTPUT, stderr="", exit_code=0, truncated=False)
        if "nxc smb" in cmd and "--rid-brute" in cmd:
            return ExecResult(stdout=_NXC_RID_BRUTE_OUTPUT, stderr="", exit_code=0, truncated=False)
        if "smbclient" in cmd and "-L" in cmd:
            return ExecResult(stdout=_SMBCLIENT_LIST_OUTPUT, stderr="", exit_code=0, truncated=False)
        if "smbclient" in cmd and "recurse" in cmd:
            return ExecResult(stdout=_SMBCLIENT_SHARE_RECURSE_OUTPUT, stderr="", exit_code=0, truncated=False)
        if "certipy" in cmd:
            return ExecResult(stdout=_CERTIPY_FIND_OUTPUT, stderr="", exit_code=0, truncated=False)
        return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]

    result = step_ad_anonymous_enum_cascade(ctx)
    assert result.passed is True
    assert result.finding_id is not None

    paths = [c.kwargs.get("path", "") for c in vault.write_note.call_args_list]
    # At minimum: finding for readable anon share + finding for ESC1 cert template
    assert any("anonymous-share" in p for p in paths)
    assert any("esc1" in p.lower() for p in paths)


def test_cascade_returns_structured_report_in_message(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Even when no finding-worthy hits, the message contains a structured
    summary listing shares/users/templates so the LLM can pivot."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-010"
    ctx = _ctx({"target": "10.10.10.1", "domain": "logging.htb"})
    ctx.vault = vault

    def fake_exec(cmd: str, *, timeout: int | None = None) -> ExecResult:
        if "nxc smb" in cmd and "--shares" in cmd:
            return ExecResult(stdout=_NXC_SHARES_OUTPUT, stderr="", exit_code=0, truncated=False)
        if "nxc smb" in cmd and "--rid-brute" in cmd:
            return ExecResult(stdout=_NXC_RID_BRUTE_OUTPUT, stderr="", exit_code=0, truncated=False)
        return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]

    result = step_ad_anonymous_enum_cascade(ctx)
    msg_lower = result.message.lower()
    # Report mentions the things found
    assert "shares" in msg_lower or "share" in msg_lower
    assert "users" in msg_lower or "user" in msg_lower
    # next_hint surfaces an actionable lead
    assert result.next_hint is not None
    assert len(result.next_hint) > 10


def test_cascade_graceful_when_all_tools_missing() -> None:
    """Sandbox without nxc/smbclient/certipy returns a failed result with
    a useful diagnostic, never crashes."""
    ctx = _ctx({"target": "10.10.10.1", "domain": "logging.htb"})

    def fake_exec(cmd: str, *, timeout: int | None = None) -> ExecResult:
        return ExecResult(stdout="", stderr="command not found", exit_code=127, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]

    result = step_ad_anonymous_enum_cascade(ctx)
    assert result.passed is False
    assert result.message  # non-empty diagnostic
