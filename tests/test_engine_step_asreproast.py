"""Unit tests for asreproast_cascade engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.asreproast_cascade import (
    _normalise_users,
    _parse_getnpusers,
    step_asreproast_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Credential, Finding

_SAMPLE_GETNPUSERS_OUTPUT = """\
Impacket v0.11.0 - Copyright 2023 Fortra

$krb5asrep$23$alice@ACME.LOCAL:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d$deadbeefdeadbeefdeadbeefdeadbeef
$krb5asrep$23$bob@ACME.LOCAL:abcdef0123456789abcdef0123456789$cafebabe1234567890fedcba9876543210
[-] User carol doesn't have UF_DONT_REQUIRE_PREAUTH set
"""

_SAMPLE_HASHCAT_CRACK = """\
$krb5asrep$23$alice@ACME.LOCAL:1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d$deadbeefdeadbeefdeadbeefdeadbeef:Welcome1!
Session..........: hashcat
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
            "users": "alice,bob,carol",
        }),
    )
    fakes = [
        ExecResult(stdout=r, stderr="", exit_code=0, truncated=False)
        for r in (exec_responses or [""])
    ]
    ctx.exec = MagicMock(side_effect=fakes)  # type: ignore[method-assign]
    return ctx


# ---------------------------------------------------------------------------
# _normalise_users
# ---------------------------------------------------------------------------

def test_normalise_users_comma_list_returns_text() -> None:
    text, is_path = _normalise_users("alice,bob,carol")
    assert not is_path
    assert text == "alice,bob,carol"


def test_normalise_users_path_returns_path() -> None:
    text, is_path = _normalise_users("/tmp/users.txt")
    assert is_path
    assert text == "/tmp/users.txt"


# ---------------------------------------------------------------------------
# _parse_getnpusers
# ---------------------------------------------------------------------------

def test_parse_getnpusers_extracts_user_domain_hash() -> None:
    rec = _parse_getnpusers(_SAMPLE_GETNPUSERS_OUTPUT)
    assert len(rec) == 2
    users = sorted(r.user for r in rec)
    assert users == ["alice", "bob"]
    assert rec[0].domain == "ACME.LOCAL"
    assert rec[0].hash.startswith("$krb5asrep$")


def test_parse_getnpusers_skips_users_without_preauth_flag() -> None:
    """Lines like '[-] User carol doesn't have UF_DONT_REQUIRE_PREAUTH'
    must not be picked up as hashes."""
    rec = _parse_getnpusers(_SAMPLE_GETNPUSERS_OUTPUT)
    assert "carol" not in {r.user for r in rec}


def test_parse_getnpusers_empty_when_no_hashes() -> None:
    assert _parse_getnpusers("Impacket v0.11.0\nno output\n") == []


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def test_orchestrator_writes_finding_and_credentials() -> None:
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-150"]
    # 4 exec calls expected:
    #   1. seed userfile  (because users arg is comma-list)
    #   2. impacket-GetNPUsers
    #   3. seed hashfile
    #   4. hashcat
    ctx = _make_ctx(
        exec_responses=[
            "3 /tmp/hellhound/asreproast.users\n",
            _SAMPLE_GETNPUSERS_OUTPUT,
            "",  # printf write
            _SAMPLE_HASHCAT_CRACK,
        ],
        vault=vault,
    )
    result = step_asreproast_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-150"
    # 1 Finding + 2 Credentials = 3 vault writes.
    assert vault.write_note.call_count == 3
    first_call = vault.write_note.call_args_list[0]
    assert first_call.kwargs["path"].startswith("findings/F-150")
    assert isinstance(first_call.kwargs["model"], Finding)
    assert first_call.kwargs["model"].cwe == "CWE-303"

    cred_models = [
        c.kwargs["model"] for c in vault.write_note.call_args_list
        if c.kwargs["path"].startswith("creds/")
    ]
    assert len(cred_models) == 2
    for cred in cred_models:
        assert isinstance(cred, Credential)
        assert cred.source == "asreproasted"
        assert cred.hash is not None and cred.hash.startswith("$krb5asrep$")


def test_orchestrator_marks_cracked_password() -> None:
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-151"]
    ctx = _make_ctx(
        exec_responses=[
            "3 /tmp/hellhound/asreproast.users\n",
            _SAMPLE_GETNPUSERS_OUTPUT,
            "",
            _SAMPLE_HASHCAT_CRACK,
        ],
        vault=vault,
    )
    step_asreproast_cascade(ctx)
    cred_models = [
        c.kwargs["model"] for c in vault.write_note.call_args_list
        if c.kwargs["path"].startswith("creds/")
    ]
    alice = next(c for c in cred_models if "alice" in c.username)
    bob = next(c for c in cred_models if "bob" in c.username)
    assert alice.password == "Welcome1!"
    assert bob.password is None


def test_orchestrator_returns_failure_when_zero_hashes() -> None:
    vault = MagicMock()
    ctx = _make_ctx(
        exec_responses=[
            "0\n",  # seed userfile
            "Impacket v0.11.0\n[-] none vulnerable\n",  # GetNPUsers empty
        ],
        vault=vault,
    )
    result = step_asreproast_cascade(ctx)
    assert not result.passed
    assert "0 AS-REP hashes" in (result.message or "")
    vault.write_note.assert_not_called()


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx(args={"target": "10.0.0.1"})  # missing domain/users
    result = step_asreproast_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")


def test_orchestrator_accepts_userfile_path_arg() -> None:
    """A path arg short-circuits the materialisation step."""
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-152"]
    # Only 3 exec calls now (skip the seed-userfile):
    #   1. impacket-GetNPUsers
    #   2. seed hashfile
    #   3. hashcat
    ctx = _make_ctx(
        exec_responses=[
            _SAMPLE_GETNPUSERS_OUTPUT,
            "",
            "",
        ],
        vault=vault,
        args={
            "target": "10.10.10.5", "domain": "acme.local",
            "users": "/tmp/hellhound/wordlists/usernames-ad.txt",
        },
    )
    result = step_asreproast_cascade(ctx)
    assert result.passed
