"""Provider-agnostic LLM client abstraction with native tool use."""
from hellhound.llm.base import (
    ContentBlock,
    LLMClient,
    Message,
    ReasoningBlock,
    Response,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolSchema,
    ToolUseBlock,
    Usage,
)
from hellhound.llm.claude import ClaudeClient
from hellhound.llm.openai_compat import PROVIDERS, OpenAICompatibleClient

__all__ = [
    "PROVIDERS",
    "ClaudeClient",
    "ContentBlock",
    "LLMClient",
    "Message",
    "OpenAICompatibleClient",
    "ReasoningBlock",
    "Response",
    "StopReason",
    "TextBlock",
    "ToolResultBlock",
    "ToolSchema",
    "ToolUseBlock",
    "Usage",
]
