"""Tests for LLM base dataclasses and the LLMClient ABC contract."""
import pytest

from hellhound.llm import (
    LLMClient,
    Message,
    Response,
    TextBlock,
    ToolResultBlock,
    ToolSchema,
    ToolUseBlock,
    Usage,
)


def test_text_block_minimal() -> None:
    b = TextBlock(text="hello")
    assert b.text == "hello"
    assert b.type == "text"


def test_tool_use_block_minimal() -> None:
    b = ToolUseBlock(id="tu_1", name="execute", input={"cmd": "ls"})
    assert b.id == "tu_1"
    assert b.name == "execute"
    assert b.input == {"cmd": "ls"}
    assert b.type == "tool_use"


def test_tool_result_block_minimal() -> None:
    b = ToolResultBlock(tool_use_id="tu_1", content="ok", is_error=False)
    assert b.tool_use_id == "tu_1"
    assert b.is_error is False


def test_message_with_mixed_content() -> None:
    m = Message(
        role="assistant",
        content=[
            TextBlock(text="thinking..."),
            ToolUseBlock(id="tu_1", name="execute", input={"cmd": "ls"}),
        ],
    )
    assert m.role == "assistant"
    assert len(m.content) == 2


def test_usage_defaults_zero() -> None:
    u = Usage()
    assert u.input_tokens == 0
    assert u.output_tokens == 0
    assert u.cached_input_tokens == 0


def test_response_has_required_fields() -> None:
    r = Response(
        content=[TextBlock(text="done")],
        stop_reason="end_turn",
        usage=Usage(input_tokens=10, output_tokens=5),
    )
    assert r.stop_reason == "end_turn"
    assert r.usage.input_tokens == 10


def test_tool_schema_minimal() -> None:
    s = ToolSchema(
        name="execute",
        description="run a command",
        input_schema={"type": "object", "properties": {"cmd": {"type": "string"}}},
    )
    assert s.name == "execute"


def test_llm_client_is_abstract() -> None:
    """LLMClient cannot be instantiated directly."""
    with pytest.raises(TypeError):
        LLMClient()  # type: ignore[abstract]


def test_llm_client_subclass_must_implement_complete() -> None:
    """A subclass that does not override complete() also cannot be instantiated."""

    class Incomplete(LLMClient):
        pass

    with pytest.raises(TypeError):
        Incomplete()  # type: ignore[abstract]


def test_llm_client_concrete_subclass_works() -> None:
    """A subclass implementing complete() is fully usable."""

    class FakeClient(LLMClient):
        def complete(
            self,
            system: str,
            messages: list[Message],
            tools: list[ToolSchema],
            max_tokens: int = 4096,
        ) -> Response:
            return Response(
                content=[TextBlock(text=f"echo:{system}")],
                stop_reason="end_turn",
                usage=Usage(),
            )

    c = FakeClient()
    r = c.complete(system="hi", messages=[], tools=[])
    assert isinstance(r, Response)
    assert r.content[0].text == "echo:hi"  # type: ignore[union-attr]


def test_reasoning_block_in_content_union() -> None:
    """ReasoningBlock is a valid ContentBlock and can live in a Message."""
    from hellhound.llm.base import ContentBlock, Message, ReasoningBlock

    block = ReasoningBlock(text="planning my next move")
    assert block.text == "planning my next move"
    assert block.type == "reasoning"

    msg = Message(role="assistant", content=[block])
    assert isinstance(msg.content[0], ReasoningBlock)
    assert isinstance(msg.content[0], ContentBlock.__args__)
