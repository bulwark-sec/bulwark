"""Tests for the engine-step dispatch branch in agent/tools.py."""
import json as _json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.tools import dispatch_tool, tool_schemas
from hellhound.audit import AuditLog
from hellhound.config import Scope
from hellhound.guards import ScopeGuard
from hellhound.vault import Vault


def test_engine_step_appears_in_tool_schemas(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every registered step is auto-published as a ToolSchema entry."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(
        name="probe_demo",
        description="Probe demo step",
        input_schema={"type": "object", "properties": {"target": {"type": "string"}}},
    )
    def _probe(ctx: StepContext) -> StepResult:
        return StepResult(passed=False)

    schemas = tool_schemas()
    names = [s.name for s in schemas]
    assert "probe_demo" in names


def test_dispatch_routes_engine_step_name_to_registered_fn(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Dispatch sees a name in _REGISTRY and calls the registered function."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})
    captured: dict[str, Any] = {}

    @register_step(
        name="probe_dispatch",
        description="Test dispatch routing",
        input_schema={"type": "object"},
    )
    def _probe(ctx: StepContext) -> StepResult:
        captured["called_with"] = ctx.args
        return StepResult(passed=True, message="routed", finding_id="F-001")

    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=["1.2.3.4/32"], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "probe_dispatch",
        {"target": "1.2.3.4"},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )

    assert is_error is False
    payload = _json.loads(content)
    assert payload["passed"] is True
    assert payload["finding_id"] == "F-001"
    assert captured["called_with"] == {"target": "1.2.3.4"}


def test_dispatch_catches_step_exception_and_returns_error(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If the engine-step raises, dispatch returns is_error=True with the message."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(name="probe_crash", description="x", input_schema={"type": "object"})
    def _crash(ctx: StepContext) -> StepResult:
        raise RuntimeError("simulated crash")

    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=[], excluded=[]))
    audit = AuditLog(tmp_vault.parent / "audit.jsonl")

    content, is_error = dispatch_tool(
        "probe_crash", {},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )
    assert is_error is True
    assert "simulated crash" in content


def test_dispatch_audits_engine_step_start_and_result(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two audit events per call: engine_step.start + engine_step.result."""
    import hellhound.agent.engine_steps as es
    monkeypatch.setattr(es, "_REGISTRY", {})

    @register_step(name="probe_audit", description="x", input_schema={"type": "object"})
    def _step(ctx: StepContext) -> StepResult:
        return StepResult(passed=True, message="ok")

    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    scope = ScopeGuard(Scope(domains=[], ips=[], excluded=[]))
    audit_path = tmp_vault.parent / "audit.jsonl"
    audit = AuditLog(audit_path)

    dispatch_tool(
        "probe_audit", {"a": 1},
        vault=Vault(tmp_vault), sandbox=sandbox,
        scope_guard=scope, audit=audit,
    )

    raw = audit_path.read_text().strip().splitlines()
    events = [_e for _e in raw if "engine_step" in _e]
    assert any('"event":"engine_step.start"' in e for e in events)
    assert any('"event":"engine_step.result"' in e for e in events)
