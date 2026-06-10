"""Tests for ClaudeClient (src/hellhound/llm/claude.py).

All SDK calls are intercepted by patching ``anthropic.Anthropic`` at the class
level, so no real network traffic occurs.
"""
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from hellhound.llm import (
    ClaudeClient,
    Message,
    Response,
    TextBlock,
    ToolResultBlock,
    ToolSchema,
    ToolUseBlock,
)

# ---------------------------------------------------------------------------
# Helpers — build a fake SDK response
# ---------------------------------------------------------------------------


def _fake_sdk_text_response(
    text: str = "pong",
    stop_reason: str = "end_turn",
    input_tokens: int = 10,
    output_tokens: int = 5,
    cache_read_input_tokens: int = 0,
    cache_creation_input_tokens: int = 0,
) -> MagicMock:
    """Return a mock that looks like ``anthropic.Message``."""
    block = MagicMock()
    block.type = "text"
    block.text = text

    usage = MagicMock()
    usage.input_tokens = input_tokens
    usage.output_tokens = output_tokens
    usage.cache_read_input_tokens = cache_read_input_tokens
    usage.cache_creation_input_tokens = cache_creation_input_tokens

    resp = MagicMock()
    resp.content = [block]
    resp.stop_reason = stop_reason
    resp.usage = usage
    return resp


def _fake_sdk_tool_use_response(
    tool_id: str = "tu_1",
    tool_name: str = "run_cmd",
    tool_input: dict[str, Any] | None = None,
    input_tokens: int = 20,
    output_tokens: int = 8,
    cache_read_input_tokens: int = 0,
    cache_creation_input_tokens: int = 0,
) -> MagicMock:
    """Return a mock that looks like an ``anthropic.Message`` with a tool_use block."""
    if tool_input is None:
        tool_input = {"cmd": "whoami"}

    block = MagicMock()
    block.type = "tool_use"
    block.id = tool_id
    block.name = tool_name
    block.input = tool_input

    usage = MagicMock()
    usage.input_tokens = input_tokens
    usage.output_tokens = output_tokens
    usage.cache_read_input_tokens = cache_read_input_tokens
    usage.cache_creation_input_tokens = cache_creation_input_tokens

    resp = MagicMock()
    resp.content = [block]
    resp.stop_reason = "tool_use"
    resp.usage = usage
    return resp


# ---------------------------------------------------------------------------
# Test 1 — basic Response structure (stop_reason, content, usage)
# ---------------------------------------------------------------------------


def test_complete_returns_response_with_correct_fields() -> None:
    """complete() returns a Response with the right stop_reason, content, and usage."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(
            return_value=_fake_sdk_text_response(
                text="hello",
                stop_reason="end_turn",
                input_tokens=12,
                output_tokens=7,
            )
        )
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        result = client.complete(
            system="you are an agent",
            messages=[Message(role="user", content=[TextBlock(text="ping")])],
            tools=[],
        )

    assert isinstance(result, Response)
    assert result.stop_reason == "end_turn"
    assert len(result.content) == 1
    assert isinstance(result.content[0], TextBlock)
    assert result.content[0].text == "hello"
    assert result.usage.input_tokens == 12
    assert result.usage.output_tokens == 7


# ---------------------------------------------------------------------------
# Test 2 — tools are passed in the correct shape
# ---------------------------------------------------------------------------


def test_tools_passed_in_sdk_shape() -> None:
    """Tools are serialised to {name, description, input_schema} and sent to the SDK."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        schema = ToolSchema(
            name="execute",
            description="run a shell command",
            input_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
        )
        client.complete(
            system="sys",
            messages=[Message(role="user", content=[TextBlock(text="go")])],
            tools=[schema],
        )

    call_kwargs = mock_create.call_args.kwargs
    assert "tools" in call_kwargs
    tool = call_kwargs["tools"][0]
    assert tool["name"] == "execute"
    assert tool["description"] == "run a shell command"
    assert tool["input_schema"] == schema.input_schema


# ---------------------------------------------------------------------------
# Test 2b — cache_control on the LAST tool (caches the whole tools array)
# ---------------------------------------------------------------------------


def test_last_tool_has_cache_control() -> None:
    """Putting cache_control on the last tool tells Anthropic to cache the
    entire tools array. With 15+ tools (~6-8K tokens), this is a 90%
    saving on input cost across the loop."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        tools = [
            ToolSchema(name="recon", description="recon", input_schema={"type": "object"}),
            ToolSchema(name="http",  description="http",  input_schema={"type": "object"}),
            ToolSchema(name="write_note", description="w", input_schema={"type": "object"}),
        ]
        client.complete(
            system="sys",
            messages=[Message(role="user", content=[TextBlock(text="go")])],
            tools=tools,
        )

    call_tools = mock_create.call_args.kwargs["tools"]
    # Only the LAST tool carries cache_control
    assert "cache_control" not in call_tools[0]
    assert "cache_control" not in call_tools[1]
    assert call_tools[-1]["cache_control"] == {"type": "ephemeral"}


def test_empty_tools_does_not_break_caching() -> None:
    """No tools sent → no `tools` key at all (no crash trying to attach
    cache_control to a missing array)."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(
            system="sys",
            messages=[Message(role="user", content=[TextBlock(text="go")])],
            tools=[],
        )

    assert "tools" not in mock_create.call_args.kwargs


# ---------------------------------------------------------------------------
# Test 2c — cache_control on the last content block of the last message
# (extends the cache past the system + tools across multi-turn loops)
# ---------------------------------------------------------------------------


def test_last_message_last_block_has_cache_control() -> None:
    """The last block of the last message carries cache_control so the
    full prefix (system + tools + history up to here) is cached. Without
    it, only system + tools hit cache and a long agent loop still pays
    full price on the accumulating history."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(
            system="sys",
            messages=[
                Message(role="user", content=[TextBlock(text="first")]),
                Message(role="assistant", content=[TextBlock(text="ok")]),
                Message(role="user", content=[TextBlock(text="now go")]),
            ],
            tools=[],
        )

    sent = mock_create.call_args.kwargs["messages"]
    # Earlier messages have no cache_control on their blocks
    assert "cache_control" not in sent[0]["content"][-1]
    assert "cache_control" not in sent[1]["content"][-1]
    # Last message's last block does
    assert sent[-1]["content"][-1]["cache_control"] == {"type": "ephemeral"}


def test_no_messages_does_not_break_caching() -> None:
    """First call (system check / health) with empty messages list must
    not crash trying to index a missing last message."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="sys", messages=[], tools=[])

    assert mock_create.call_args.kwargs["messages"] == []


# ---------------------------------------------------------------------------
# Test 3 — system is wrapped with cache_control
# ---------------------------------------------------------------------------


def test_system_wrapped_with_cache_control() -> None:
    """The system param sent to the SDK is a list with cache_control: ephemeral."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(
            system="you are a pentest agent",
            messages=[],
            tools=[],
        )

    call_kwargs = mock_create.call_args.kwargs
    system_arg = call_kwargs["system"]
    assert isinstance(system_arg, list)
    assert len(system_arg) == 1
    block = system_arg[0]
    assert block["type"] == "text"
    assert block["text"] == "you are a pentest agent"
    assert block["cache_control"] == {"type": "ephemeral"}


# ---------------------------------------------------------------------------
# Test 3b — OAuth mode leads with the Claude Code identity block
# (without it, the subscription 429s premium models — see _CLAUDE_CODE_IDENTITY)
# ---------------------------------------------------------------------------

_CC_IDENTITY = "You are Claude Code, Anthropic's official CLI for Claude."


def test_oauth_mode_prepends_claude_code_identity(tmp_path: Any) -> None:
    """OAuth (subscription) requests must identify as Claude Code: the FIRST
    system block is the identity string, the pentest prompt follows it and
    keeps the cache_control breakpoint so both are cached together."""
    import json

    creds = tmp_path / ".credentials.json"
    creds.parent.mkdir(parents=True, exist_ok=True)
    creds.write_text(json.dumps(
        {"claudeAiOauth": {"accessToken": "sk-ant-oat-XYZ"}},
    ))
    with patch(
        "hellhound.llm.claude._claude_credentials_path", return_value=creds,
    ), patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key=None)  # OAuth path
        client.complete(system="you are a pentest agent", messages=[], tools=[])

    system_arg = mock_create.call_args.kwargs["system"]
    assert len(system_arg) == 2
    # First block = exact Claude Code identity, no cache_control on it.
    assert system_arg[0]["text"] == _CC_IDENTITY
    assert "cache_control" not in system_arg[0]
    # Second block = the real prompt, carrying the cache breakpoint.
    assert system_arg[1]["text"] == "you are a pentest agent"
    assert system_arg[1]["cache_control"] == {"type": "ephemeral"}


def test_api_key_mode_omits_claude_code_identity() -> None:
    """API-key mode hits the real API, which needs no identity gate — the
    system block must NOT be prefixed with the Claude Code identity."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="you are a pentest agent", messages=[], tools=[])

    system_arg = mock_create.call_args.kwargs["system"]
    assert len(system_arg) == 1
    assert system_arg[0]["text"] == "you are a pentest agent"


# ---------------------------------------------------------------------------
# Test 4 — cache_read_input_tokens maps to Usage.cached_input_tokens
# ---------------------------------------------------------------------------


def test_cache_read_maps_to_cached_input_tokens() -> None:
    """SDK cache_read_input_tokens is surfaced as Usage.cached_input_tokens."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(
            return_value=_fake_sdk_text_response(cache_read_input_tokens=300)
        )
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        result = client.complete(system="s", messages=[], tools=[])

    assert result.usage.cached_input_tokens == 300


# ---------------------------------------------------------------------------
# Test 4b — C2: Usage.input_tokens must be the GRAND TOTAL (incl. cache)
# ---------------------------------------------------------------------------
# Regression for the v5.5-audit C2 cost undercount. Anthropic's input_tokens
# EXCLUDES cache_read + cache_creation, whereas CostGuard's formula (and the
# OpenAI-compat client) treat input_tokens as the grand total it then nets the
# cache out of. Without normalizing, the fresh tokens were billed ~$0 whenever
# prompt caching was active (i.e. always), silently blowing the budget cap.


def test_input_tokens_is_grand_total_including_cache() -> None:
    """SDK reports 100k fresh + 800k cache-read + 100k cache-creation; the
    surfaced Usage.input_tokens must be the 1M grand total so CostGuard nets
    the cache out correctly instead of double-subtracting it."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(
            return_value=_fake_sdk_text_response(
                input_tokens=100_000,
                cache_read_input_tokens=800_000,
                cache_creation_input_tokens=100_000,
            )
        )
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        result = client.complete(system="s", messages=[], tools=[])

    assert result.usage.input_tokens == 1_000_000
    assert result.usage.cached_input_tokens == 800_000
    assert result.usage.cache_write_input_tokens == 100_000


def test_claude_usage_feeds_costguard_without_undercount() -> None:
    """End-to-end: the parsed Usage, fed to CostGuard, bills the 100k fresh
    tokens at full input price — not ~$0 as the undercount produced."""
    from hellhound.guards.cost import CostGuard

    with patch("anthropic.Anthropic") as mock_cls:
        mock_cls.return_value.messages.create = MagicMock(
            return_value=_fake_sdk_text_response(
                input_tokens=100_000,
                output_tokens=0,
                cache_read_input_tokens=800_000,
                cache_creation_input_tokens=100_000,
            )
        )
        client = ClaudeClient(api_key="sk-test")
        u = client.complete(system="s", messages=[], tools=[]).usage

    g = CostGuard(budget_usd=100.0, model="claude-sonnet-4-6")
    g.record(
        input_tokens=u.input_tokens,
        output_tokens=u.output_tokens,
        cached_input_tokens=u.cached_input_tokens,
        cache_write_input_tokens=u.cache_write_input_tokens,
    )
    # 100k fresh @ $3 + 800k cached @ $0.30 + 100k write @ $3.75
    # = 0.30 + 0.24 + 0.375 = 0.915
    assert g.spent_usd == pytest.approx(0.915, abs=0.01)


# ---------------------------------------------------------------------------
# Test 5 — tool_use blocks in the response produce ToolUseBlock objects
# ---------------------------------------------------------------------------


def test_tool_use_block_in_response() -> None:
    """When the model emits a tool_use block, the parser produces a ToolUseBlock."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(
            return_value=_fake_sdk_tool_use_response(
                tool_id="tu_42",
                tool_name="run_cmd",
                tool_input={"cmd": "id"},
            )
        )
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        result = client.complete(system="s", messages=[], tools=[])

    assert result.stop_reason == "tool_use"
    assert len(result.content) == 1
    block = result.content[0]
    assert isinstance(block, ToolUseBlock)
    assert block.id == "tu_42"
    assert block.name == "run_cmd"
    assert block.input == {"cmd": "id"}


# ---------------------------------------------------------------------------
# Test 6 — multi-turn round trip serialisation
# ---------------------------------------------------------------------------


def test_multi_turn_tool_round_trip_serialised_correctly() -> None:
    """ToolUseBlock (assistant) + ToolResultBlock (user) are serialised to SDK shape."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response(text="done"))
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        conversation = [
            Message(role="user", content=[TextBlock(text="run id")]),
            Message(
                role="assistant",
                content=[
                    ToolUseBlock(id="tu_1", name="run_cmd", input={"cmd": "id"})
                ],
            ),
            Message(
                role="user",
                content=[
                    ToolResultBlock(
                        tool_use_id="tu_1",
                        content="uid=0(root)",
                        is_error=False,
                    )
                ],
            ),
        ]
        client.complete(system="s", messages=conversation, tools=[])

    sdk_messages = mock_create.call_args.kwargs["messages"]
    assert len(sdk_messages) == 3

    # Second message: assistant tool_use
    asst_blocks = sdk_messages[1]["content"]
    assert asst_blocks[0]["type"] == "tool_use"
    assert asst_blocks[0]["id"] == "tu_1"
    assert asst_blocks[0]["name"] == "run_cmd"
    assert asst_blocks[0]["input"] == {"cmd": "id"}

    # Third message: user tool_result
    user_blocks = sdk_messages[2]["content"]
    assert user_blocks[0]["type"] == "tool_result"
    assert user_blocks[0]["tool_use_id"] == "tu_1"
    assert user_blocks[0]["content"] == "uid=0(root)"
    assert user_blocks[0]["is_error"] is False


# ---------------------------------------------------------------------------
# Test 7 — thinking="adaptive" adds thinking param; disabled omits it
# ---------------------------------------------------------------------------


def test_thinking_adaptive_adds_thinking_param() -> None:
    """thinking='adaptive' adds thinking: {'type': 'adaptive'} to the SDK call."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="s", messages=[], tools=[], thinking="adaptive")

    call_kwargs = mock_create.call_args.kwargs
    assert "thinking" in call_kwargs
    assert call_kwargs["thinking"] == {"type": "adaptive"}


def test_thinking_disabled_omits_thinking_param() -> None:
    """Default thinking='disabled' must NOT send a thinking key to the SDK."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="s", messages=[], tools=[])  # default

    call_kwargs = mock_create.call_args.kwargs
    assert "thinking" not in call_kwargs


# ---------------------------------------------------------------------------
# Test 8 — effort="high" adds output_config; effort=None omits it
# ---------------------------------------------------------------------------


def test_effort_high_adds_output_config() -> None:
    """effort='high' sends output_config: {'effort': 'high'} to the SDK."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="s", messages=[], tools=[], effort="high")

    call_kwargs = mock_create.call_args.kwargs
    assert "output_config" in call_kwargs
    assert call_kwargs["output_config"] == {"effort": "high"}


def test_effort_none_omits_output_config() -> None:
    """Default effort=None must NOT send output_config to the SDK."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(system="s", messages=[], tools=[])  # default

    call_kwargs = mock_create.call_args.kwargs
    assert "output_config" not in call_kwargs


# ---------------------------------------------------------------------------
# Test 9 — temperature / top_p / top_k are NEVER passed
# ---------------------------------------------------------------------------


def test_temperature_top_p_top_k_never_passed() -> None:
    """temperature, top_p, and top_k must never appear in any SDK call kwargs."""
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="sk-test")
        client.complete(
            system="s",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[],
            thinking="adaptive",
            effort="high",
        )

    call_kwargs = mock_create.call_args.kwargs
    assert "temperature" not in call_kwargs
    assert "top_p" not in call_kwargs
    assert "top_k" not in call_kwargs


# ---------------------------------------------------------------------------
# Test 10 — construction-time `thinking` default + per-call override
# ---------------------------------------------------------------------------


def test_claude_client_init_thinking_default_used_by_complete() -> None:
    """ClaudeClient(__init__) accepts a `thinking` arg that becomes the
    default used by complete() when no per-call override is given.

    This lets the CLI configure the client once at construction time,
    matching the OpenAICompatibleClient pattern (extra_body in __init__).
    """
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        # Construct with thinking="adaptive" — should be the stored default.
        client = ClaudeClient(api_key="k", model="claude-sonnet-4-6", thinking="adaptive")
        client.complete(system="s", messages=[], tools=[])

    # The SDK call should have received the thinking parameter
    # equivalent to "adaptive" mode.
    kwargs = mock_create.call_args.kwargs
    # Anthropic SDK shape: thinking={"type": "adaptive"} when adaptive is on.
    assert "thinking" in kwargs
    assert kwargs["thinking"].get("type") != "disabled"


def test_claude_client_per_call_thinking_overrides_init_default() -> None:
    """Even with thinking='adaptive' at construction, a per-call
    complete(thinking='disabled') overrides for that specific call.
    (Defensive: ensures construction-time config doesn't silently ignore
    per-call escape hatches.)
    """
    with patch("anthropic.Anthropic") as mock_cls:
        mock_create = MagicMock(return_value=_fake_sdk_text_response())
        mock_cls.return_value.messages.create = mock_create

        client = ClaudeClient(api_key="k", model="claude-sonnet-4-6", thinking="adaptive")
        client.complete(system="s", messages=[], tools=[], thinking="disabled")

    kwargs = mock_create.call_args.kwargs
    # Per-call "disabled" should win — either omitted entirely or
    # explicitly the disabled shape (whichever the existing code does).
    assert "thinking" not in kwargs or kwargs["thinking"].get("type") == "disabled"
