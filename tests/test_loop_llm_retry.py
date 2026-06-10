"""AgentLoop retries transient LLM errors (timeouts / 5xx / connection)
before killing the engagement. Fatal errors (401, 400) propagate immediately."""

from pathlib import Path
from typing import Any
from unittest.mock import patch

from hellhound.agent.loop import AgentLoop
from hellhound.audit.log import AuditLog
from hellhound.config import Scope
from hellhound.guards.cost import CostGuard
from hellhound.guards.scope import ScopeGuard
from hellhound.llm.base import Message, Response, TextBlock, Usage
from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    (vault_root / "INDEX.md").write_text("# Empty\n")
    return Vault(vault_root)


class _StubSandbox:
    def execute(self, cmd: str, timeout: int = 300) -> Any:
        raise AssertionError("not called")  # pragma: no cover


def _ok_response() -> Response:
    return Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=1, output_tokens=1),
    )


class APIConnectionError(Exception):
    """Mirrors anthropic.APIConnectionError class name for the retry matcher."""


class APITimeoutError(Exception):
    """Mirrors anthropic.APITimeoutError class name for the retry matcher."""


class BadRequestError(Exception):
    """Fatal — must NOT be retried."""


class _FlakyLLM:
    """Raises ``failures`` transient errors then returns ok_response."""

    def __init__(self, failures: int, exc_cls: type[Exception]) -> None:
        self._remaining = failures
        self._exc_cls = exc_cls
        self.calls = 0

    def complete(
        self, system: str, messages: list[Message], tools: list[Any],
        max_tokens: int = 4096,
    ) -> Response:
        self.calls += 1
        if self._remaining > 0:
            self._remaining -= 1
            raise self._exc_cls("simulated transient failure")
        return _ok_response()


def _loop(llm: Any, vault: Vault, tmp_path: Path) -> AgentLoop:
    return AgentLoop(
        llm=llm,
        model="claude-sonnet-4-6",
        sandbox=_StubSandbox(),  # type: ignore[arg-type]
        scope_guard=ScopeGuard(Scope(ips=["10.10.10.42/32"])),
        cost_guard=CostGuard(budget_usd=5.0, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.log"),
        vault=vault,
        system_prompt="test",
        max_steps=2,
        chain_reasoner_enabled=False,
    )


def test_retries_apiconnection_error_and_succeeds(tmp_path: Path) -> None:
    llm = _FlakyLLM(failures=2, exc_cls=APIConnectionError)
    loop = _loop(llm, _make_vault(tmp_path), tmp_path)
    # Patch time.sleep so the test doesn't actually wait the backoff.
    with patch("hellhound.agent.loop.time.sleep"):
        result = loop.run("hello")
    assert llm.calls == 3, f"expected 3 calls (2 failures + 1 success), got {llm.calls}"
    assert "LLM error" not in result


def test_retries_apitimeout_error_and_succeeds(tmp_path: Path) -> None:
    llm = _FlakyLLM(failures=1, exc_cls=APITimeoutError)
    loop = _loop(llm, _make_vault(tmp_path), tmp_path)
    with patch("hellhound.agent.loop.time.sleep"):
        result = loop.run("hello")
    assert llm.calls == 2
    assert "LLM error" not in result


def test_does_not_retry_fatal_bad_request(tmp_path: Path) -> None:
    """4xx (other than 429) is a programming bug — retrying just burns budget."""
    llm = _FlakyLLM(failures=10, exc_cls=BadRequestError)
    loop = _loop(llm, _make_vault(tmp_path), tmp_path)
    with patch("hellhound.agent.loop.time.sleep"):
        result = loop.run("hello")
    assert llm.calls == 1, "must not retry on BadRequestError"
    assert "LLM error" in result


def test_emits_llm_retry_event(tmp_path: Path) -> None:
    """Operator visibility — the /run page can show retry attempts."""
    llm = _FlakyLLM(failures=1, exc_cls=APIConnectionError)
    events: list[dict[str, Any]] = []

    loop = _loop(llm, _make_vault(tmp_path), tmp_path)
    loop.on_event = events.append
    with patch("hellhound.agent.loop.time.sleep"):
        loop.run("hello")

    retry_events = [e for e in events if e.get("type") == "llm.retry"]
    assert retry_events, f"expected llm.retry event, got: {[e.get('type') for e in events]}"
    assert retry_events[0].get("attempt") == 1


def test_gives_up_after_max_retries(tmp_path: Path) -> None:
    """Don't loop forever — after 3 attempts (initial + 2 retries) propagate."""
    llm = _FlakyLLM(failures=99, exc_cls=APIConnectionError)
    loop = _loop(llm, _make_vault(tmp_path), tmp_path)
    with patch("hellhound.agent.loop.time.sleep"):
        result = loop.run("hello")
    # 1 initial + 2 retries = 3 total before giving up.
    assert llm.calls == 3
    assert "LLM error" in result
