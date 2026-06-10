"""LLMClient base interface and shared dataclasses.

A minimal abstraction over Claude / DeepSeek / GLM / Kimi tool-use APIs.
The dataclasses model only what the AgentLoop needs (text, tool_use,
tool_result, usage). Provider adapters translate to/from native shapes.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal


@dataclass
class TextBlock:
    text: str = ""
    type: Literal["text"] = "text"


@dataclass
class ToolUseBlock:
    id: str = ""
    name: str = ""
    input: dict[str, Any] = field(default_factory=dict)
    type: Literal["tool_use"] = "tool_use"


@dataclass
class ToolResultBlock:
    tool_use_id: str = ""
    content: str = ""
    is_error: bool = False
    type: Literal["tool_result"] = "tool_result"


@dataclass
class ReasoningBlock:
    """Provider-internal reasoning trace (Kimi reasoning_content,
    Claude thinking, DeepSeek-Reasoner reasoning).

    Round-tripped to the provider on subsequent requests so the model
    sees its own prior thinking. Never included in user-facing output
    (filtered out of final_text by TextBlock isinstance check) or in
    the audit chain (provider state, not an action).
    """

    text: str = ""
    type: Literal["reasoning"] = "reasoning"


ContentBlock = TextBlock | ToolUseBlock | ToolResultBlock | ReasoningBlock


@dataclass
class Message:
    role: Literal["user", "assistant"]
    content: list[ContentBlock]


@dataclass
class Usage:
    # input_tokens is the GRAND TOTAL of all input the model saw, INCLUDING the
    # cached + cache-write portions below. Clients normalize to this convention
    # (Anthropic's raw input_tokens excludes cache; the Claude client adds it
    # back) so CostGuard nets the cache out uniformly across providers.
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0  # Anthropic: cache_read_input_tokens (~0.1x normal)
    cache_write_input_tokens: int = 0  # Anthropic: cache_creation_input_tokens (~1.25x)


StopReason = Literal[
    "end_turn",
    "tool_use",
    "max_tokens",
    "stop_sequence",
    "pause_turn",  # server-side tool loop hit iteration limit; resend to continue
    "refusal",  # provider refused on safety grounds
    "model_context_window_exceeded",  # context full (Claude 4.5+)
    "error",
]


@dataclass
class Response:
    content: list[ContentBlock]
    stop_reason: StopReason
    usage: Usage


@dataclass
class ToolSchema:
    name: str
    description: str
    input_schema: dict[str, Any]


class LLMClient(ABC):
    """Abstract LLM client with native tool use.

    Implementations must:
      - Accept a `system` prompt as a string.
      - Accept conversation `messages` as a list of `Message`.
      - Accept `tools` as a list of `ToolSchema` (provider-agnostic).
      - Return a `Response` with content blocks, stop reason, and usage stats.

    Implementations SHOULD use prompt caching where the provider supports
    it (Anthropic) on the system prompt and tool list.
    """

    @abstractmethod
    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSchema],
        max_tokens: int = 16384,
    ) -> Response:
        """Execute one round-trip with the LLM and return the parsed response.

        Default ``max_tokens=16384`` accommodates verbose reasoning traces
        plus a tool-call burst per turn. The previous 4096 default caused
        finish_reason=length on dense AD-recon turns (observed on HTB
        Logging field test 2026-05-11 — agent died at step 35/80 with
        only 35% of the budget spent).
        """
