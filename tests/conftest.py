"""Shared pytest fixtures + helpers."""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.sandbox import ExecResult


@pytest.fixture
def tmp_vault(tmp_path: Path) -> Path:
    """Empty vault directory at a temp path with required subdirs."""
    vault = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault / sub).mkdir(parents=True)
    (vault / "INDEX.md").write_text("# Empty engagement\n")
    return vault


def make_step_ctx(
    http_responses: list[str] | str = "",
    *,
    args: dict[str, Any] | None = None,
    bridge_ip: str = "172.18.0.5",
    **overrides: Any,
) -> StepContext:
    """Build a StepContext over a mock sandbox for engine-step unit tests.

    Centralizes the ~12 lines of sandbox/StepContext/http-mock scaffolding that
    were copy-pasted across the engine-step test files. ``http_responses`` may
    be a single string (ctx.http returns it every call) or a list (returned in
    order via side_effect). vault/scope/audit default to fresh MagicMocks; pass
    overrides to supply your own.
    """
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    # Real set (not a MagicMock attr) so the per-stack lessons auto-inject dedup
    # in the write_note handler works if a step routes through dispatch_tool.
    sandbox._lessons_auto_inject_stacks = set()
    sandbox.bridge_ip = bridge_ip
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=args if args is not None else {},
    )
    if isinstance(http_responses, str):
        fake = ExecResult(stdout=http_responses, stderr="", exit_code=0, truncated=False)
        ctx.http = MagicMock(return_value=fake)  # type: ignore[method-assign]
    else:
        responses = [
            ExecResult(stdout=r, stderr="", exit_code=0, truncated=False)
            for r in http_responses
        ]
        ctx.http = MagicMock(side_effect=responses)  # type: ignore[method-assign]
    return ctx
