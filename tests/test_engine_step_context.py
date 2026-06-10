"""Tests for StepContext — the bag of tools an engine-step uses."""
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.guards.scope import ScopeViolation
from hellhound.sandbox import ExecResult


def test_step_context_carries_all_required_handles() -> None:
    """StepContext bundles sandbox/vault/scope/audit + per-call args + timeout."""
    sandbox = MagicMock()
    vault = MagicMock()
    scope = MagicMock()
    audit = MagicMock()
    ctx = StepContext(
        sandbox=sandbox,
        vault=vault,
        scope=scope,
        audit=audit,
        args={"target": "http://10.129.50.1/api/users"},
        timeout_s=60,
    )
    assert ctx.sandbox is sandbox
    assert ctx.vault is vault
    assert ctx.scope is scope
    assert ctx.audit is audit
    assert ctx.args == {"target": "http://10.129.50.1/api/users"}
    assert ctx.timeout_s == 60


def test_step_context_default_timeout_is_60_seconds() -> None:
    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={},
    )
    assert ctx.timeout_s == 60


def test_ctx_http_calls_scope_check_before_request(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every http() call MUST go through scope_guard.check first."""
    scope = MagicMock()
    audit = MagicMock()
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(stdout="OK 200", stderr="", exit_code=0, truncated=False)
    ctx = StepContext(sandbox=sandbox, vault=MagicMock(), scope=scope, audit=audit, args={})

    ctx.http("GET", "http://10.129.50.1/api/users")

    scope.check.assert_called_once()
    cmd_arg = scope.check.call_args.args[0]
    assert "10.129.50.1" in cmd_arg
    assert "GET" in cmd_arg


def test_ctx_http_raises_on_scope_violation() -> None:
    """If scope.check raises, the http call propagates the exception."""
    scope = MagicMock()
    scope.check.side_effect = ScopeViolation("IP '8.8.8.8' not in authorized ranges")
    ctx = StepContext(sandbox=MagicMock(), vault=MagicMock(), scope=scope, audit=MagicMock(), args={})

    with pytest.raises(ScopeViolation):
        ctx.http("GET", "http://8.8.8.8/")


def test_ctx_http_audits_request_and_response() -> None:
    """The audit log captures one event per http call (engine_step.http)."""
    audit = MagicMock()
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(
        stdout="HTTP/1.1 200 OK\nServer: nginx\n\nbody", stderr="", exit_code=0, truncated=False,
    )
    ctx = StepContext(sandbox=sandbox, vault=MagicMock(), scope=MagicMock(), audit=audit, args={})

    ctx.http("GET", "http://10.129.50.1/api")

    audit.append.assert_called()
    event = audit.append.call_args_list[-1].args[0]
    assert event["event"] == "engine_step.http"
    assert event["method"] == "GET"
    assert event["url"] == "http://10.129.50.1/api"


def test_ctx_exec_calls_scope_check_and_audits() -> None:
    """ctx.exec mirrors ctx.http: scope check first, audit afterwards."""
    scope = MagicMock()
    audit = MagicMock()
    sandbox = MagicMock()
    sandbox.execute.return_value = ExecResult(stdout="root", stderr="", exit_code=0, truncated=False)
    ctx = StepContext(sandbox=sandbox, vault=MagicMock(), scope=scope, audit=audit, args={})

    result = ctx.exec("id")

    scope.check.assert_called_once_with("id")
    sandbox.execute.assert_called_once()
    audit.append.assert_called()
    event = audit.append.call_args_list[-1].args[0]
    assert event["event"] == "engine_step.exec"
    assert event["cmd"] == "id"
    assert result.exit_code == 0
