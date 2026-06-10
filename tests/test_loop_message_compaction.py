"""AgentLoop compacts old tool_result content past a threshold so a
long-running engagement doesn't OOM the LLM context window. The most
recent K tool results stay verbatim (the live working set); older
ones get replaced by a tiny placeholder pointing the agent at the vault."""

from pathlib import Path

from hellhound.agent.loop import (
    _COMPACTION_KEEP_RECENT_TOOL_RESULTS,
    _COMPACTION_PLACEHOLDER,
    _COMPACTION_TRIGGER_MESSAGE_COUNT,
    AgentLoop,
)
from hellhound.audit.log import AuditLog
from hellhound.config import Scope
from hellhound.guards.cost import CostGuard
from hellhound.guards.scope import ScopeGuard
from hellhound.llm.base import Message, ToolResultBlock
from hellhound.vault.store import Vault


def _make_vault(tmp_path: Path) -> Vault:
    vault_root = tmp_path / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_root / sub).mkdir(parents=True)
    return Vault(vault_root)


def _stub_loop(tmp_path: Path) -> AgentLoop:
    class _Sandbox:
        pass

    return AgentLoop(
        llm=object(),  # type: ignore[arg-type]
        model="x",
        sandbox=_Sandbox(),  # type: ignore[arg-type]
        scope_guard=ScopeGuard(Scope(ips=["1.2.3.4/32"])),
        cost_guard=CostGuard(budget_usd=1.0, model="claude-sonnet-4-6"),
        audit=AuditLog(tmp_path / "audit.log"),
        vault=_make_vault(tmp_path),
        system_prompt="x",
        max_steps=1,
        chain_reasoner_enabled=False,
    )


def _fat_tool_result(tool_use_id: str, body_chars: int = 6000) -> ToolResultBlock:
    return ToolResultBlock(tool_use_id=tool_use_id, content="x" * body_chars, is_error=False)


def test_compaction_noop_under_threshold(tmp_path: Path) -> None:
    """A short conversation must not be touched — paying compaction overhead
    on a 3-step run is a waste."""
    loop = _stub_loop(tmp_path)
    loop.messages = [
        Message(role="user", content=[]),
        Message(role="assistant", content=[]),
    ]
    original = list(loop.messages)
    loop._compact_messages()
    assert loop.messages == original


def test_compaction_replaces_old_tool_results_with_placeholder(tmp_path: Path) -> None:
    """Past the trigger threshold, OLD tool_result content is collapsed to a
    placeholder while KEEP_RECENT-many newest tool_results stay verbatim."""
    loop = _stub_loop(tmp_path)
    # Build a long history: 60 messages, every other one is an assistant
    # with one fat tool_result block following it.
    msgs: list[Message] = []
    for i in range(_COMPACTION_TRIGGER_MESSAGE_COUNT + 4):
        msgs.append(Message(role="user", content=[_fat_tool_result(f"t-{i}")]))
    loop.messages = msgs

    loop._compact_messages()

    # Count how many tool_results were left untouched
    untouched = 0
    placeholdered = 0
    for m in loop.messages:
        for b in m.content:
            if isinstance(b, ToolResultBlock):
                if b.content == _COMPACTION_PLACEHOLDER:
                    placeholdered += 1
                else:
                    untouched += 1
    assert untouched == _COMPACTION_KEEP_RECENT_TOOL_RESULTS, (
        f"expected {_COMPACTION_KEEP_RECENT_TOOL_RESULTS} fresh tool_results, "
        f"got {untouched} (compacted={placeholdered})"
    )
    assert placeholdered > 0, "no compaction happened"


def test_compaction_preserves_tool_use_ids(tmp_path: Path) -> None:
    """tool_use_id MUST stay intact — the Anthropic API thread breaks if
    a tool_result references an id that's been mutated."""
    loop = _stub_loop(tmp_path)
    msgs: list[Message] = []
    for i in range(_COMPACTION_TRIGGER_MESSAGE_COUNT + 2):
        msgs.append(Message(role="user", content=[_fat_tool_result(f"keep-{i}")]))
    loop.messages = msgs

    loop._compact_messages()

    ids_after = [
        b.tool_use_id
        for m in loop.messages
        for b in m.content
        if isinstance(b, ToolResultBlock)
    ]
    expected_ids = [f"keep-{i}" for i in range(_COMPACTION_TRIGGER_MESSAGE_COUNT + 2)]
    assert ids_after == expected_ids


def test_compaction_does_not_touch_text_blocks(tmp_path: Path) -> None:
    """Plain text blocks (user prompts, assistant explanations) carry signal
    the LLM actually needs to keep — don't summarise them away."""
    from hellhound.llm.base import TextBlock
    loop = _stub_loop(tmp_path)
    msgs: list[Message] = []
    msgs.append(Message(role="user", content=[TextBlock(text="bootstrap mission brief")]))
    for i in range(_COMPACTION_TRIGGER_MESSAGE_COUNT + 2):
        msgs.append(Message(role="user", content=[_fat_tool_result(f"t-{i}")]))
    loop.messages = msgs

    loop._compact_messages()

    first = loop.messages[0]
    assert isinstance(first.content[0], TextBlock)
    assert first.content[0].text == "bootstrap mission brief"
