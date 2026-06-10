"""Unit tests for kerberoast_cascade engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.kerberoast_cascade import (
    _parse_getuserspns,
    _parse_hashcat_show,
    step_kerberoast_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Credential, Finding

_SAMPLE_GETUSERSPNS_OUTPUT = """\
Impacket v0.11.0 - Copyright 2023 Fortra

ServicePrincipalName                       Name      MemberOf  PasswordLastSet      LastLogon            Delegation
-----------------------------------------  --------  --------  -------------------  -------------------  ----------
http/web01.acme.local                      svc-web             2024-01-15 10:23:45  2024-12-01 08:11:22
mssql/sql01.acme.local:1433                svc-sql             2024-03-22 14:18:32  <never>

$krb5tgs$23$*svc-web$ACME.LOCAL$http/web01.acme.local*$1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d$deadbeefdeadbeefdeadbeefdeadbeef
$krb5tgs$23$*svc-sql$ACME.LOCAL$mssql/sql01.acme.local:1433*$abcdef0123456789abcdef0123456789$cafebabe1234567890fedcba9876543210
"""

_SAMPLE_HASHCAT_CRACK = """\
$krb5tgs$23$*svc-web$ACME.LOCAL$http/web01.acme.local*$1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d$deadbeefdeadbeefdeadbeefdeadbeef:Summer2024!
Session..........: hashcat
Status...........: Running
"""


def _make_ctx(
    exec_responses: list[str] | None = None, **overrides: Any
) -> StepContext:
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = "172.18.0.5"
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop("args", {
            "target": "10.10.10.5", "domain": "acme.local",
            "username": "alice", "password": "Welcome1",
        }),
    )
    if exec_responses is None:
        exec_responses = [""]
    fakes = [
        ExecResult(stdout=r, stderr="", exit_code=0, truncated=False)
        for r in exec_responses
    ]
    ctx.exec = MagicMock(side_effect=fakes)  # type: ignore[method-assign]
    return ctx


# ---------------------------------------------------------------------------
# _parse_getuserspns
# ---------------------------------------------------------------------------

def test_parse_getuserspns_extracts_account_spn_hash_pairs() -> None:
    roasted = _parse_getuserspns(_SAMPLE_GETUSERSPNS_OUTPUT)
    assert len(roasted) == 2
    accounts = sorted(r.account for r in roasted)
    assert accounts == ["svc-sql", "svc-web"]
    web = next(r for r in roasted if r.account == "svc-web")
    assert web.spn == "http/web01.acme.local"
    assert web.hash.startswith("$krb5tgs$23$")


def test_parse_getuserspns_handles_spn_with_port() -> None:
    """mssql/host:1433 has a colon — must not break parsing."""
    roasted = _parse_getuserspns(_SAMPLE_GETUSERSPNS_OUTPUT)
    sql = next(r for r in roasted if r.account == "svc-sql")
    assert sql.spn == "mssql/sql01.acme.local:1433"


def test_parse_getuserspns_empty_when_no_hashes() -> None:
    assert _parse_getuserspns("Impacket v0.11.0\n\nno SPN accounts\n") == []


# ---------------------------------------------------------------------------
# _parse_hashcat_show
# ---------------------------------------------------------------------------

def test_parse_hashcat_show_extracts_cracked_pairs() -> None:
    cracked = _parse_hashcat_show(_SAMPLE_HASHCAT_CRACK)
    assert len(cracked) == 1
    plain = next(iter(cracked.values()))
    assert plain == "Summer2024!"


def test_parse_hashcat_show_empty_when_no_cracks() -> None:
    assert _parse_hashcat_show("Recovered: 0/2\n") == {}


def test_parse_hashcat_show_handles_spn_colon_in_hash() -> None:
    """Regression: SPN like 'mssql/host:1433' contains a colon inside the
    hash itself — a non-greedy regex would split at the SPN colon and
    misattribute the plaintext. Anchoring on the trailing $<hex>:
    fixes this."""
    line = (
        "$krb5tgs$23$*svc-sql$ACME.LOCAL$mssql/sql01.acme.local:1433"
        "*$abcdef0123456789abcdef0123456789$cafebabe1234567890fedcba9876543210"
        ":Database1!"
    )
    cracked = _parse_hashcat_show(line + "\n")
    assert len(cracked) == 1
    # Key = entire hash (incl. SPN colon), value = plaintext.
    plain = next(iter(cracked.values()))
    assert plain == "Database1!"
    hash_key = next(iter(cracked))
    assert hash_key.endswith("$cafebabe1234567890fedcba9876543210")


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_writes_finding_when_hashes_harvested() -> None:
    vault = MagicMock()
    # The cascade calls next_finding_id once.
    vault.next_finding_id.side_effect = ["F-100"]
    # Three exec calls expected: GetUserSPNs, seed-hashfile, hashcat.
    ctx = _make_ctx(
        exec_responses=[
            _SAMPLE_GETUSERSPNS_OUTPUT,
            "2 /tmp/hellhound/kerberoast.hashes\n",
            _SAMPLE_HASHCAT_CRACK,
        ],
        vault=vault,
    )
    result = step_kerberoast_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-100"
    # Vault was written to multiple times: 1 Finding + 2 Credentials = 3 writes.
    assert vault.write_note.call_count == 3
    # Finding goes first.
    first_call = vault.write_note.call_args_list[0]
    assert first_call.kwargs["path"].startswith("findings/F-100")
    assert isinstance(first_call.kwargs["model"], Finding)
    assert first_call.kwargs["model"].cwe == "CWE-309"
    # Credentials follow.
    cred_calls = [
        c for c in vault.write_note.call_args_list
        if c.kwargs["path"].startswith("creds/")
    ]
    assert len(cred_calls) == 2
    for call in cred_calls:
        cred = call.kwargs["model"]
        assert isinstance(cred, Credential)
        assert cred.source == "kerberoasted"
        assert cred.host == "10.10.10.5"
        assert cred.service == "kerberos"
        assert cred.hash is not None and cred.hash.startswith("$krb5tgs$")


def test_orchestrator_marks_password_on_cracked_credential() -> None:
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-101"]
    ctx = _make_ctx(
        exec_responses=[
            _SAMPLE_GETUSERSPNS_OUTPUT,
            "2 /tmp/hellhound/kerberoast.hashes\n",
            _SAMPLE_HASHCAT_CRACK,
        ],
        vault=vault,
    )
    step_kerberoast_cascade(ctx)
    cred_calls = [
        c for c in vault.write_note.call_args_list
        if c.kwargs["path"].startswith("creds/")
    ]
    web_cred = next(
        c.kwargs["model"] for c in cred_calls
        if "svc-web" in c.kwargs["model"].username
    )
    sql_cred = next(
        c.kwargs["model"] for c in cred_calls
        if "svc-sql" in c.kwargs["model"].username
    )
    assert web_cred.password == "Summer2024!"   # the cracked one
    assert sql_cred.password is None            # uncracked


def test_orchestrator_returns_failure_when_zero_hashes() -> None:
    vault = MagicMock()
    ctx = _make_ctx(
        exec_responses=["Impacket v0.11.0\n\nERROR: Bad credentials\n"],
        vault=vault,
    )
    result = step_kerberoast_cascade(ctx)
    assert not result.passed
    assert "0 TGS hashes" in (result.message or "")
    # No finding written when nothing harvested.
    vault.write_note.assert_not_called()


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx(args={"target": "10.0.0.1"})  # missing domain/user/pw
    result = step_kerberoast_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")
