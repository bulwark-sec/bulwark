"""OpenAI-compatible LLM client (DeepSeek / Kimi / GLM / generic).

Uses the `openai` SDK against any Chat Completions compatible endpoint via
``base_url`` override. Less feature-rich than ``ClaudeClient``: most
providers don't expose Anthropic-style prompt caching, extended thinking,
or the effort parameter — they ship a Chat Completions endpoint and that
is what we use.

What this client supports:
- Native tool use via OpenAI ``tools`` + ``tool_calls`` shapes
- Per-provider usage accounting (DeepSeek exposes ``prompt_cache_hit_tokens``;
  others ship 0)
- Stop reason mapping to our ``StopReason`` literal

What it does NOT support (V1 work):
- Provider-specific caching protocols (DeepSeek context cache header,
  Moonshot session API, ...)
- Streaming (the AgentLoop is non-streaming for V0)
- Adaptive thinking / effort (Anthropic-only)
"""
import json
from typing import Any

import openai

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

# Built-in provider configurations. The CLI uses these to map a friendly
# `--provider` name to the right base_url + env var + default model.
PROVIDERS: dict[str, dict[str, str]] = {
    "deepseek": {
        "base_url": "https://api.deepseek.com",
        # DeepSeek V4 split the SKU into Pro / Flash. Pro is the smarter
        # model (better tool calling); Flash is the cheaper one (~3x).
        # Override per engagement via `--model deepseek-v4-flash` if you
        # want the budget version.
        "default_model": "deepseek-v4-pro",
        "env_var": "DEEPSEEK_API_KEY",
    },
    "kimi": {
        # Standard Moonshot/Kimi platform (chat + coding via the same endpoint).
        "base_url": "https://api.moonshot.ai/v1",
        "default_model": "kimi-k2.6",
        "env_var": "KIMI_API_KEY",
    },
    "kimi-code": {
        # Kimi for Coding (Allegro subscription). Dedicated coding endpoint
        # with the stable `kimi-for-coding` model alias. The alias auto-points
        # to the latest underlying model — see https://www.kimi.com/code/docs/en/.
        "base_url": "https://api.kimi.com/coding/v1",
        "default_model": "kimi-for-coding",
        "env_var": "KIMI_API_KEY",
    },
    "glm": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "default_model": "glm-5.1",
        "env_var": "GLM_API_KEY",
    },
}


# OpenAI Chat Completions `finish_reason` → our `StopReason` literal.
_FINISH_TO_STOP: dict[str, StopReason] = {
    "stop": "end_turn",
    "tool_calls": "tool_use",
    "length": "max_tokens",
    "content_filter": "refusal",
    "function_call": "tool_use",  # legacy single-function-call shape
}


def _to_openai_messages(system: str, messages: list[Message]) -> list[dict[str, Any]]:
    """Translate our Message list into the OpenAI Chat Completions shape.

    Our ToolUseBlock → OpenAI assistant message with tool_calls.
    Our ToolResultBlock → OpenAI tool message with tool_call_id.
    """
    out: list[dict[str, Any]] = [{"role": "system", "content": system}]
    for m in messages:
        # Aggregate text + tool calls per message
        text_parts: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        tool_results: list[dict[str, Any]] = []
        for block in m.content:
            if isinstance(block, TextBlock):
                text_parts.append(block.text)
            elif isinstance(block, ToolUseBlock):
                tool_calls.append({
                    "id": block.id,
                    "type": "function",
                    "function": {
                        "name": block.name,
                        "arguments": json.dumps(block.input),
                    },
                })
            elif isinstance(block, ToolResultBlock):
                tool_results.append({
                    "role": "tool",
                    "tool_call_id": block.tool_use_id,
                    "content": block.content,
                })

        if tool_results:
            # Each tool result becomes its own `role: tool` message
            out.extend(tool_results)
            continue

        msg: dict[str, Any] = {"role": m.role}
        if text_parts:
            msg["content"] = "\n".join(text_parts)
        if tool_calls:
            msg["tool_calls"] = tool_calls
            # OpenAI requires content to be present (can be null) when tool_calls is set
            msg.setdefault("content", None)
        # V1: round-trip ReasoningBlocks to providers that support
        # reasoning_content (Kimi K2.6 thinking mode). Concatenate any
        # reasoning blocks on this message into a single message-level
        # field. Only emitted on assistant messages — Kimi's contract
        # only accepts it there.
        reasoning_text = "".join(
            b.text for b in m.content if isinstance(b, ReasoningBlock)
        )
        if reasoning_text and m.role == "assistant":
            msg["reasoning_content"] = reasoning_text
        out.append(msg)
    return out


def _to_openai_tools(tools: list[ToolSchema]) -> list[dict[str, Any]]:
    """Translate our ToolSchema list into the OpenAI tools shape."""
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def _parse_response(completion: Any) -> Response:
    """Translate an OpenAI ChatCompletion into our Response dataclass."""
    choice = completion.choices[0]
    msg = choice.message

    content: list[ContentBlock] = []
    # V1: extract reasoning_content (Kimi K2.6 thinking mode). Prepended
    # so the LLM's reasoning is the first block — matches the chronological
    # order in which the model produced it.
    reasoning = getattr(msg, "reasoning_content", None) or ""
    if reasoning:
        content.append(ReasoningBlock(text=reasoning))
    if msg.content:
        content.append(TextBlock(text=msg.content))
    if getattr(msg, "tool_calls", None):
        for tc in msg.tool_calls:
            try:
                args = json.loads(tc.function.arguments) if tc.function.arguments else {}
            except json.JSONDecodeError:
                args = {"_raw_arguments": tc.function.arguments}
            content.append(
                ToolUseBlock(id=tc.id, name=tc.function.name, input=args)
            )

    finish_reason = choice.finish_reason or "stop"
    stop_reason: StopReason = _FINISH_TO_STOP.get(finish_reason, "error")

    sdk_usage = completion.usage
    # DeepSeek exposes prompt_cache_hit_tokens (cached input). Others ship 0.
    cached_in = (
        getattr(sdk_usage, "prompt_cache_hit_tokens", None)
        or getattr(sdk_usage, "cached_tokens", None)
        or 0
    )
    usage = Usage(
        input_tokens=sdk_usage.prompt_tokens or 0,
        output_tokens=sdk_usage.completion_tokens or 0,
        cached_input_tokens=int(cached_in),
        # No provider in this group exposes a "cache write" metric distinct
        # from prompt_tokens. Keep 0 — CostGuard will charge cache writes
        # at normal input rate, which is the correct behaviour for non-
        # Anthropic providers.
        cache_write_input_tokens=0,
    )

    return Response(content=content, stop_reason=stop_reason, usage=usage)


class OpenAICompatibleClient(LLMClient):
    """LLM client targeting any OpenAI Chat Completions compatible endpoint.

    Use ``OpenAICompatibleClient.for_provider("deepseek", api_key)`` for a
    one-line construction, or pass ``base_url`` directly for a custom
    endpoint.

    The ``default_headers`` param lets callers inject a custom User-Agent
    or other HTTP headers — required for the Kimi for Coding endpoint
    which has a server-side User-Agent allowlist (it accepts known coding
    agents only). The CLI sets ``User-Agent: BULWARK/<version>`` for the
    kimi-code provider by default.

    The ``extra_body`` param is merged into every chat-completion request
    body. Kimi K2.5/K2.6 default to thinking-enabled and require
    ``reasoning_content`` round-tripped in tool messages; passing
    ``{"thinking": {"type": "disabled"}}`` opts out cleanly.
    """

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str,
        max_retries: int = 2,
        default_headers: dict[str, str] | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> None:
        self._client = openai.OpenAI(
            api_key=api_key,
            base_url=base_url,
            max_retries=max_retries,
            default_headers=default_headers or None,
        )
        self._model = model
        self._extra_body = extra_body or {}

    @classmethod
    def for_provider(
        cls,
        provider: str,
        api_key: str,
        model: str | None = None,
        max_retries: int = 2,
        default_headers: dict[str, str] | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> "OpenAICompatibleClient":
        """Construct using a built-in provider name (deepseek / kimi / glm).

        Raises KeyError on an unknown provider with a list of known names.
        ``model`` defaults to the provider's recommended default.
        ``default_headers`` are passed straight to the OpenAI client and
        merged with the SDK's defaults. ``extra_body`` is merged into every
        chat-completion request body.
        """
        if provider not in PROVIDERS:
            known = ", ".join(sorted(PROVIDERS))
            raise KeyError(f"unknown provider: {provider!r}; known: {known}")
        cfg = PROVIDERS[provider]
        return cls(
            api_key=api_key,
            model=model or cfg["default_model"],
            base_url=cfg["base_url"],
            max_retries=max_retries,
            default_headers=default_headers,
            extra_body=extra_body,
        )

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSchema],
        max_tokens: int = 16384,
    ) -> Response:
        """Send one round-trip to the provider and return a parsed Response.

        Raises
        ------
        openai.APIError
            All SDK exceptions propagate raw — RateLimitError, BadRequestError,
            APIStatusError, APIConnectionError, etc. The SDK auto-retries 429
            and 5xx with exponential backoff (default ``max_retries=2``); only
            terminal failures reach the caller.
        """
        kwargs: dict[str, Any] = {
            "model": self._model,
            "messages": _to_openai_messages(system, messages),
            "max_tokens": max_tokens,
        }
        if tools:
            kwargs["tools"] = _to_openai_tools(tools)
        if self._extra_body:
            kwargs["extra_body"] = self._extra_body

        completion = self._client.chat.completions.create(**kwargs)
        return _parse_response(completion)
