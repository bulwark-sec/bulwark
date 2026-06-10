"""Tests for OpenAICompatibleClient — DeepSeek / Kimi / GLM via the openai SDK.

All HTTP is mocked at the SDK level; no real API calls.
"""
from unittest.mock import MagicMock, patch

import pytest

from hellhound.llm import (
    PROVIDERS,
    Message,
    OpenAICompatibleClient,
    ReasoningBlock,
    TextBlock,
    ToolResultBlock,
    ToolSchema,
    ToolUseBlock,
)


def _mock_completion(
    text: str = "hello",
    tool_calls: list[dict[str, str]] | None = None,
    finish_reason: str = "stop",
    prompt_tokens: int = 100,
    completion_tokens: int = 50,
    cached_tokens: int = 0,
) -> MagicMock:
    """Build a mock object shaped like an OpenAI ChatCompletion."""
    msg = MagicMock()
    msg.content = text
    # Default to no reasoning_content; tests that exercise V1 thinking-mode
    # set this explicitly. Without this the MagicMock auto-vivifies the
    # attribute into a truthy child mock and breaks V0.5 backward compat.
    msg.reasoning_content = None
    if tool_calls:
        mock_calls = []
        for tc in tool_calls:
            m = MagicMock()
            m.id = tc["id"]
            m.function.name = tc["name"]
            m.function.arguments = tc["arguments"]
            mock_calls.append(m)
        msg.tool_calls = mock_calls
    else:
        msg.tool_calls = None

    choice = MagicMock()
    choice.message = msg
    choice.finish_reason = finish_reason

    usage = MagicMock()
    usage.prompt_tokens = prompt_tokens
    usage.completion_tokens = completion_tokens
    usage.prompt_cache_hit_tokens = cached_tokens
    usage.cached_tokens = None  # alternate field name some providers use

    completion = MagicMock()
    completion.choices = [choice]
    completion.usage = usage
    return completion


# --- PROVIDERS registry -----------------------------------------------------

def test_providers_registered() -> None:
    """All V0 providers must be in the registry with required fields."""
    assert {"deepseek", "kimi", "kimi-code", "glm"} == set(PROVIDERS)
    for name, cfg in PROVIDERS.items():
        assert "base_url" in cfg, name
        assert "default_model" in cfg, name
        assert "env_var" in cfg, name
        assert cfg["base_url"].startswith("https://"), name


def test_kimi_code_uses_dedicated_endpoint() -> None:
    """Kimi for Coding (Allegro plan) has its own endpoint distinct from
    the general Moonshot/Kimi platform — confirmed at
    https://www.kimi.com/code/docs/en/."""
    assert PROVIDERS["kimi-code"]["base_url"] == "https://api.kimi.com/coding/v1"
    assert PROVIDERS["kimi-code"]["default_model"] == "kimi-for-coding"
    # Standard Kimi remains on the moonshot.ai endpoint.
    assert PROVIDERS["kimi"]["base_url"] == "https://api.moonshot.ai/v1"
    assert PROVIDERS["kimi"]["base_url"] != PROVIDERS["kimi-code"]["base_url"]


def test_for_provider_unknown_raises() -> None:
    with pytest.raises(KeyError, match="unknown provider"):
        OpenAICompatibleClient.for_provider("openai", api_key="x")


def test_for_provider_uses_default_model() -> None:
    c = OpenAICompatibleClient.for_provider("kimi", api_key="x")
    assert c._model == "kimi-k2.6"


def test_for_provider_model_override() -> None:
    c = OpenAICompatibleClient.for_provider("deepseek", api_key="x", model="deepseek-coder-v2")
    assert c._model == "deepseek-coder-v2"


# --- Constructor ------------------------------------------------------------

def test_constructor_passes_base_url_and_retries_to_sdk() -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        OpenAICompatibleClient(
            api_key="key", model="m", base_url="https://x.com", max_retries=5
        )
        kwargs = mock_openai.call_args.kwargs
        assert kwargs["api_key"] == "key"
        assert kwargs["base_url"] == "https://x.com"
        assert kwargs["max_retries"] == 5


def test_default_headers_passed_to_sdk() -> None:
    """Custom User-Agent (Kimi-for-Coding allowlist bypass) reaches openai.OpenAI."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        OpenAICompatibleClient(
            api_key="k",
            model="m",
            base_url="https://x",
            default_headers={"User-Agent": "KimiCLI/1.41.0"},
        )
        kwargs = mock_openai.call_args.kwargs
        assert kwargs["default_headers"] == {"User-Agent": "KimiCLI/1.41.0"}


def test_extra_body_forwarded_on_chat_completions() -> None:
    """extra_body (e.g. {'thinking': {'type': 'disabled'}} for Kimi) is sent on every call."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(
            api_key="k",
            model="m",
            base_url="https://x",
            extra_body={"thinking": {"type": "disabled"}},
        )
        c.complete(
            system="s",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[],
        )
        kwargs = client_inst.chat.completions.create.call_args.kwargs
        assert kwargs["extra_body"] == {"thinking": {"type": "disabled"}}


# --- complete() — happy path ------------------------------------------------

def test_complete_returns_text_block() -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion("hi there")
        c = OpenAICompatibleClient(api_key="x", model="deepseek-v4", base_url="https://x")
        resp = c.complete(
            system="sys", messages=[Message(role="user", content=[TextBlock(text="hi")])], tools=[]
        )
        assert resp.stop_reason == "end_turn"
        assert isinstance(resp.content[0], TextBlock)
        assert resp.content[0].text == "hi there"
        assert resp.usage.input_tokens == 100
        assert resp.usage.output_tokens == 50


def test_complete_passes_system_in_messages_array() -> None:
    """OpenAI Chat Completions requires system to be the first message."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        c.complete(system="you are X", messages=[
            Message(role="user", content=[TextBlock(text="hi")]),
        ], tools=[])
        kwargs = client_inst.chat.completions.create.call_args.kwargs
        msgs = kwargs["messages"]
        assert msgs[0] == {"role": "system", "content": "you are X"}
        assert msgs[1]["role"] == "user"
        assert msgs[1]["content"] == "hi"


def test_complete_passes_tools_in_openai_shape() -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        c.complete(
            system="x",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[
                ToolSchema(
                    name="execute",
                    description="run shell",
                    input_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
                )
            ],
        )
        kwargs = client_inst.chat.completions.create.call_args.kwargs
        assert kwargs["tools"][0]["type"] == "function"
        assert kwargs["tools"][0]["function"]["name"] == "execute"
        assert kwargs["tools"][0]["function"]["description"] == "run shell"
        assert kwargs["tools"][0]["function"]["parameters"]["type"] == "object"


def test_complete_omits_tools_when_empty() -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        c.complete(system="x", messages=[
            Message(role="user", content=[TextBlock(text="hi")])
        ], tools=[])
        kwargs = client_inst.chat.completions.create.call_args.kwargs
        assert "tools" not in kwargs


# --- Tool use round-trip ----------------------------------------------------

def test_tool_use_blocks_parsed_from_response() -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion(
            text="",
            tool_calls=[
                {"id": "call_1", "name": "execute", "arguments": '{"cmd": "ls"}'}
            ],
            finish_reason="tool_calls",
        )
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        resp = c.complete(system="x", messages=[
            Message(role="user", content=[TextBlock(text="run ls")])
        ], tools=[])
        assert resp.stop_reason == "tool_use"
        tool_uses = [b for b in resp.content if isinstance(b, ToolUseBlock)]
        assert len(tool_uses) == 1
        assert tool_uses[0].name == "execute"
        assert tool_uses[0].input == {"cmd": "ls"}


def test_assistant_tool_use_serialized_correctly() -> None:
    """Round-trip: a Message with ToolUseBlock should serialize to OpenAI's
    assistant + tool_calls shape on the next request."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        c.complete(
            system="x",
            messages=[
                Message(role="user", content=[TextBlock(text="probe")]),
                Message(role="assistant", content=[
                    ToolUseBlock(id="call_1", name="execute", input={"cmd": "curl"}),
                ]),
                Message(role="user", content=[
                    ToolResultBlock(tool_use_id="call_1", content="alive", is_error=False),
                ]),
            ],
            tools=[],
        )
        msgs = client_inst.chat.completions.create.call_args.kwargs["messages"]
        # Find the assistant message with tool_calls
        assistant = [m for m in msgs if m.get("role") == "assistant" and m.get("tool_calls")]
        assert len(assistant) == 1
        assert assistant[0]["tool_calls"][0]["id"] == "call_1"
        assert assistant[0]["tool_calls"][0]["function"]["name"] == "execute"
        # Find the tool result message
        tool_msgs = [m for m in msgs if m.get("role") == "tool"]
        assert len(tool_msgs) == 1
        assert tool_msgs[0]["tool_call_id"] == "call_1"
        assert tool_msgs[0]["content"] == "alive"


def test_malformed_tool_arguments_fall_back_to_raw() -> None:
    """If a provider emits non-JSON in tool arguments, capture the raw string
    rather than crashing the agent loop."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion(
            text="",
            tool_calls=[
                {"id": "c1", "name": "execute", "arguments": "not-json"}
            ],
            finish_reason="tool_calls",
        )
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        resp = c.complete(system="x", messages=[
            Message(role="user", content=[TextBlock(text="hi")])
        ], tools=[])
        tu = next(b for b in resp.content if isinstance(b, ToolUseBlock))
        assert tu.input == {"_raw_arguments": "not-json"}


# --- stop_reason mapping ----------------------------------------------------

@pytest.mark.parametrize(
    "finish,expected",
    [
        ("stop", "end_turn"),
        ("tool_calls", "tool_use"),
        ("length", "max_tokens"),
        ("content_filter", "refusal"),
        ("function_call", "tool_use"),
        ("unknown_value", "error"),
    ],
)
def test_finish_reason_mapped_to_our_stop_reason(finish: str, expected: str) -> None:
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion(
            finish_reason=finish
        )
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        resp = c.complete(
            system="x", messages=[Message(role="user", content=[TextBlock(text="hi")])], tools=[]
        )
        assert resp.stop_reason == expected


# --- Usage tracking ---------------------------------------------------------

def test_cached_tokens_from_deepseek_field_name() -> None:
    """DeepSeek's usage object exposes prompt_cache_hit_tokens."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion(
            cached_tokens=80
        )
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        resp = c.complete(
            system="x", messages=[Message(role="user", content=[TextBlock(text="hi")])], tools=[]
        )
        assert resp.usage.cached_input_tokens == 80


def test_no_temperature_top_p_top_k_passed() -> None:
    """V0 deliberately omits sampling params for cross-provider consistency."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        client_inst.chat.completions.create.return_value = _mock_completion()
        c = OpenAICompatibleClient(api_key="x", model="m", base_url="https://x")
        c.complete(
            system="x", messages=[Message(role="user", content=[TextBlock(text="hi")])], tools=[]
        )
        kwargs = client_inst.chat.completions.create.call_args.kwargs
        assert "temperature" not in kwargs
        assert "top_p" not in kwargs
        assert "top_k" not in kwargs


# --- V1: reasoning_content parsing (Kimi K2.6 thinking mode) ----------------


def test_parses_reasoning_content_into_reasoning_block() -> None:
    """When the SDK message has reasoning_content, _parse_response prepends
    a ReasoningBlock to the Response content list."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst

        completion = _mock_completion(text="here's my answer")
        completion.choices[0].message.reasoning_content = (
            "Step 1: I should curl the target. "
            "Step 2: Then check robots.txt."
        )
        tc = MagicMock()
        tc.id = "t1"
        tc.function.name = "execute"
        tc.function.arguments = '{"cmd": "curl -I http://x"}'
        completion.choices[0].message.tool_calls = [tc]
        client_inst.chat.completions.create.return_value = completion

        c = OpenAICompatibleClient(api_key="k", model="m", base_url="https://x")
        resp = c.complete(
            system="s",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[],
        )

    assert isinstance(resp.content[0], ReasoningBlock)
    assert "Step 1" in resp.content[0].text
    assert isinstance(resp.content[1], TextBlock)
    assert resp.content[1].text == "here's my answer"
    assert isinstance(resp.content[2], ToolUseBlock)


def test_no_reasoning_block_when_field_absent() -> None:
    """Backward compatibility with V0.5: responses without reasoning_content
    produce a Response with no ReasoningBlock."""
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst

        completion = _mock_completion(text="ok")
        completion.choices[0].message.reasoning_content = None
        client_inst.chat.completions.create.return_value = completion

        c = OpenAICompatibleClient(api_key="k", model="m", base_url="https://x")
        resp = c.complete(
            system="s",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[],
        )

    assert not any(isinstance(b, ReasoningBlock) for b in resp.content)


def test_no_reasoning_block_when_field_empty_string() -> None:
    """Empty reasoning_content is treated the same as absent (V1 contract).

    Locks in the `getattr(...) or ""` pattern against future refactors
    that might switch to `is not None`, which would inject an empty
    ReasoningBlock.
    """
    with patch("hellhound.llm.openai_compat.openai.OpenAI") as mock_openai:
        client_inst = MagicMock()
        mock_openai.return_value = client_inst
        completion = _mock_completion(text="ok")
        completion.choices[0].message.reasoning_content = ""
        client_inst.chat.completions.create.return_value = completion
        c = OpenAICompatibleClient(api_key="k", model="m", base_url="https://x")
        resp = c.complete(
            system="s",
            messages=[Message(role="user", content=[TextBlock(text="hi")])],
            tools=[],
        )
    assert not any(isinstance(b, ReasoningBlock) for b in resp.content)


def test_serializes_reasoning_block_as_message_level_field() -> None:
    """When an assistant Message contains ReasoningBlock(s), they are
    concatenated and emitted as a message-level reasoning_content field
    on the assistant entry sent to the provider."""
    from hellhound.llm.openai_compat import _to_openai_messages

    msgs = [
        Message(role="user", content=[TextBlock(text="recon X")]),
        Message(
            role="assistant",
            content=[
                ReasoningBlock(text="planning step 1"),
                ToolUseBlock(id="t1", name="execute", input={"cmd": "id"}),
            ],
        ),
        Message(
            role="user",
            content=[
                ToolResultBlock(
                    tool_use_id="t1", content="exit_code=0", is_error=False
                )
            ],
        ),
    ]

    out = _to_openai_messages(system="sys", messages=msgs)

    # Order: system, user, assistant, tool.
    assert out[0]["role"] == "system"
    assert out[1]["role"] == "user"
    assert out[2]["role"] == "assistant"
    assert out[3]["role"] == "tool"

    # The assistant entry must carry reasoning_content at the message level.
    assert out[2]["reasoning_content"] == "planning step 1"
    # Tool calls must still be present.
    assert "tool_calls" in out[2]
    assert out[2]["tool_calls"][0]["id"] == "t1"
