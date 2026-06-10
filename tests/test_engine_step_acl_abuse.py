"""Unit tests for acl_abuse_cascade engine-step."""
import json
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.acl_abuse_cascade import (
    _AttackEdge,
    _extract_attack_edges,
    _is_high_value,
    step_acl_abuse_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding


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
    fakes = [
        ExecResult(stdout=r, stderr="", exit_code=0, truncated=False)
        for r in (exec_responses or [""])
    ]
    ctx.exec = MagicMock(side_effect=fakes)  # type: ignore[method-assign]
    return ctx


# ---------------------------------------------------------------------------
# _is_high_value
# ---------------------------------------------------------------------------

def test_is_high_value_matches_domain_admins() -> None:
    assert _is_high_value("DOMAIN ADMINS@ACME.LOCAL")
    assert _is_high_value("Domain Admins@acme.local")  # case-insensitive


def test_is_high_value_matches_other_privileged_groups() -> None:
    assert _is_high_value("ENTERPRISE ADMINS@ACME.LOCAL")
    assert _is_high_value("ADMINISTRATORS@ACME.LOCAL")
    assert _is_high_value("BACKUP OPERATORS@ACME.LOCAL")
    assert _is_high_value("DOMAIN CONTROLLERS@ACME.LOCAL")


def test_is_high_value_rejects_regular_user() -> None:
    assert not _is_high_value("ALICE@ACME.LOCAL")
    assert not _is_high_value("SVC-WEB@ACME.LOCAL")


# ---------------------------------------------------------------------------
# _extract_attack_edges
# ---------------------------------------------------------------------------

def test_extract_returns_edge_for_high_impact_ace_on_da() -> None:
    data = {
        "data": [
            {
                "Properties": {"name": "DOMAIN ADMINS@ACME.LOCAL"},
                "category": "groups",
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-1000-1500",
                        "PrincipalType": "User",
                        "RightName": "GenericAll",
                        "IsInherited": False,
                    },
                ],
            },
        ],
    }
    edges = _extract_attack_edges(data)
    assert len(edges) == 1
    assert edges[0].principal == "S-1-5-21-1000-1500"
    assert edges[0].right == "GenericAll"
    assert edges[0].target == "DOMAIN ADMINS@ACME.LOCAL"


def test_extract_skips_low_impact_right_on_da() -> None:
    """ReadProperty / Enumerate / GetChangesAll aren't immediate-compromise
    rights, so they don't make the cut."""
    data = {
        "data": [
            {
                "Properties": {"name": "DOMAIN ADMINS@ACME.LOCAL"},
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-...",
                        "PrincipalType": "User",
                        "RightName": "ReadProperty",
                        "IsInherited": False,
                    },
                ],
            },
        ],
    }
    assert _extract_attack_edges(data) == []


def test_extract_skips_high_impact_ace_on_non_privileged_target() -> None:
    """GenericAll over a regular user is interesting but the cascade
    deliberately filters to high-value targets to avoid noise."""
    data = {
        "data": [
            {
                "Properties": {"name": "BOB@ACME.LOCAL"},
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-...",
                        "PrincipalType": "User",
                        "RightName": "GenericAll",
                        "IsInherited": False,
                    },
                ],
            },
        ],
    }
    assert _extract_attack_edges(data) == []


def test_extract_handles_multiple_aces_per_object() -> None:
    data = {
        "data": [
            {
                "Properties": {"name": "DOMAIN ADMINS@ACME.LOCAL"},
                "Aces": [
                    {
                        "PrincipalSID": "S-1-5-21-...-1500",
                        "PrincipalType": "User",
                        "RightName": "GenericAll",
                    },
                    {
                        "PrincipalSID": "S-1-5-21-...-1600",
                        "PrincipalType": "Group",
                        "RightName": "WriteDacl",
                    },
                    {
                        "PrincipalSID": "S-1-5-21-...-1700",
                        "PrincipalType": "User",
                        "RightName": "ReadProperty",
                    },
                ],
            },
        ],
    }
    edges = _extract_attack_edges(data)
    assert len(edges) == 2  # ReadProperty filtered out
    rights = sorted(e.right for e in edges)
    assert rights == ["GenericAll", "WriteDacl"]


def test_extract_handles_empty_or_malformed_data() -> None:
    assert _extract_attack_edges({}) == []
    assert _extract_attack_edges({"data": "not a list"}) == []
    assert _extract_attack_edges({"data": [None, {"Properties": {}}, "junk"]}) == []


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

_VALID_BH_GROUPS = {
    "data": [
        {
            "Properties": {"name": "DOMAIN ADMINS@ACME.LOCAL"},
            "category": "groups",
            "Aces": [
                {
                    "PrincipalSID": "S-1-5-21-1000-1500",
                    "PrincipalType": "User",
                    "RightName": "GenericAll",
                    "IsInherited": False,
                },
            ],
        },
    ],
}


def test_orchestrator_writes_finding_per_edge() -> None:
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-200", "F-201"]
    # 6 exec calls expected:
    #   1. mkdir workdir
    #   2. bloodhound-python (output contains "Done in")
    #   3. ls *.zip
    #   4. unzip
    #   5. cat users.json
    #   6. cat groups.json
    #   7. cat computers.json
    # But our test only has 1 group with 1 edge → 1 finding.
    ctx = _make_ctx(
        exec_responses=[
            "",                              # mkdir
            "Done in 45s\n",                 # bloodhound-python
            "/tmp/hellhound/bloodhound/20260601_acme.zip\n",  # ls
            "Archive: 20260601_acme.zip\nextracted.\n",  # unzip
            "",                              # users.json (empty)
            json.dumps(_VALID_BH_GROUPS),    # groups.json
            "",                              # computers.json (empty)
        ],
        vault=vault,
    )
    result = step_acl_abuse_cascade(ctx)
    assert result.passed
    assert result.finding_id == "F-200"
    assert vault.write_note.call_count == 1
    call = vault.write_note.call_args_list[0]
    finding = call.kwargs["model"]
    assert isinstance(finding, Finding)
    assert finding.cwe == "CWE-269"
    assert "DOMAIN ADMINS" in finding.title.upper()


def test_orchestrator_returns_failure_when_bloodhound_did_not_complete() -> None:
    """If 'Done in' never appears we treat the run as a failure."""
    ctx = _make_ctx(
        exec_responses=[
            "",
            "ERROR: LDAP bind failed: invalidCredentials\n",
        ],
    )
    result = step_acl_abuse_cascade(ctx)
    assert not result.passed
    assert "did not report completion" in (result.message or "")


def test_orchestrator_returns_failure_when_no_zip_produced() -> None:
    ctx = _make_ctx(
        exec_responses=[
            "",
            "Done in 45s\n",
            "",  # ls returns empty
        ],
    )
    result = step_acl_abuse_cascade(ctx)
    assert not result.passed
    assert "no .zip" in (result.message or "")


def test_orchestrator_returns_failure_when_no_attack_edges_found() -> None:
    """Bloodhound ran successfully but the domain has no high-impact ACL
    edges to surface — that's a legitimate negative result."""
    ctx = _make_ctx(
        exec_responses=[
            "",
            "Done in 45s\n",
            "/tmp/hellhound/bloodhound/20260601_acme.zip\n",
            "extracted.\n",
            "",  # users.json
            json.dumps({"data": []}),  # groups.json — empty
            "",  # computers.json
        ],
    )
    result = step_acl_abuse_cascade(ctx)
    assert not result.passed
    assert "no high-impact ACEs" in (result.message or "")


def test_orchestrator_rejects_missing_args() -> None:
    ctx = _make_ctx(args={"target": "10.0.0.1"})
    result = step_acl_abuse_cascade(ctx)
    assert not result.passed
    assert "required" in (result.message or "")


def test_attack_edge_is_frozen() -> None:
    edge = _AttackEdge(
        principal="S-1", principal_type="User",
        target="DA", target_type="Group",
        right="GenericAll", inherited=False,
    )
    import pytest
    with pytest.raises(AttributeError):
        edge.right = "WriteDacl"  # type: ignore[misc]
