"""Anthropic Claude implementation of LLMClient.

Wraps the ``anthropic`` SDK with:

- **Prompt caching**: the system prompt is always wrapped with
  ``cache_control: {"type": "ephemeral"}`` so repeated calls with the same
  system text hit the Anthropic cache (5-min TTL, 1.25x write cost, 0.1x read
  cost).  See https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching

- **Adaptive thinking** (opt-in): pass ``thinking="adaptive"`` to enable
  Claude's extended reasoning mode.  Omitting or passing ``thinking="disabled"``
  (the default) sends no ``thinking`` key at all — no silent behaviour change.

- **Effort** (opt-in): pass ``effort="high"`` (or ``"low"|"medium"|"max"``) to
  set ``output_config``.  ``None`` omits the key entirely.

- **No temperature / top_p / top_k**: these parameters are intentionally
  omitted because they are rejected on Opus 4.7 and we want forward-compat.

- **Auto-retry**: the SDK retries 429 and 5xx errors with exponential back-off
  (``max_retries=2`` by default); no custom retry logic is needed here.
"""

import json
import time
from pathlib import Path
from typing import Any, Literal

import anthropic

from hellhound.llm.base import (
    ContentBlock,
    LLMClient,
    Message,
    Response,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolSchema,
    ToolUseBlock,
    Usage,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _message_to_sdk(msg: Message) -> dict[str, Any]:
    """Convert our ``Message`` to the Anthropic API wire format.

    Each content block is serialised to the matching ``*Param`` dict shape
    accepted by ``messages.create``.
    """
    content: list[dict[str, Any]] = []
    for block in msg.content:
        if isinstance(block, TextBlock):
            content.append({"type": "text", "text": block.text})
        elif isinstance(block, ToolUseBlock):
            content.append(
                {
                    "type": "tool_use",
                    "id": block.id,
                    "name": block.name,
                    "input": block.input,
                }
            )
        elif isinstance(block, ToolResultBlock):
            content.append(
                {
                    "type": "tool_result",
                    "tool_use_id": block.tool_use_id,
                    "content": block.content,
                    "is_error": block.is_error,
                }
            )
        # Other block types (ThinkingBlock etc.) never appear in *our* Message
        # objects — they live only in the SDK response path.
    return {"role": msg.role, "content": content}


def _parse_stop_reason(raw: str | None) -> StopReason:
    """Map the SDK stop_reason string to our ``StopReason`` Literal.

    Unknown values fall back to ``"error"`` rather than raising, so a future
    SDK version adding a new stop reason does not crash the agent loop.
    """
    valid: set[str] = {
        "end_turn",
        "tool_use",
        "max_tokens",
        "stop_sequence",
        "pause_turn",
        "refusal",
        "model_context_window_exceeded",
        "error",
    }
    if raw in valid:
        return raw  # type: ignore[return-value]
    return "error"


# ---------------------------------------------------------------------------
# Client
# ---------------------------------------------------------------------------


def _claude_credentials_path() -> Path:
    """Where Claude Code writes its OAuth credentials after `claude /login`.

    Wrapped in a function (not a module constant) so tests can patch this
    to point at a tmp_path without monkey-patching Path.home()."""
    return Path.home() / ".claude" / ".credentials.json"


def _read_oauth_token_from_credentials_file(path: Path) -> str | None:
    """Read the OAuth access token from Claude Code's credentials store.

    Claude Code writes `~/.claude/.credentials.json` after `claude /login`.
    The shape is::

        {
          "claudeAiOauth": {
            "accessToken": "sk-ant-oat-...",
            "refreshToken": "...",
            "expiresAt": <unix-ts-ms>,
            "scopes": [...],
            "subscriptionType": "pro" | "max"
          }
        }

    Returns the access token if the file exists with the expected shape
    and a non-empty token, None otherwise (missing file, corrupted JSON,
    unexpected shape, blank token). Never raises — silent None lets the
    caller fall back to API-key auth without surfacing inappropriate
    errors when the user just hasn't set up Claude Code yet."""
    if not path.is_file():
        return None
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return None
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return None
    oauth = data.get("claudeAiOauth") if isinstance(data, dict) else None
    if not isinstance(oauth, dict):
        return None
    token = oauth.get("accessToken")
    if not isinstance(token, str) or not token:
        return None
    return token


class ClaudeClient(LLMClient):
    """Anthropic Claude LLM client with prompt caching, thinking, and effort.

    Parameters
    ----------
    api_key:
        Anthropic API key. Optional — when omitted (or blank), the client
        tries to read an OAuth access token from Claude Code's credentials
        store (`~/.claude/.credentials.json`, written by `claude /login`).
        OAuth-mode calls are billed against the user's Claude Pro/Max
        subscription (Agent SDK credit quota) instead of per-token API
        billing. Same pattern aider / continue.dev / opencode use.
        Explicit api_key always takes precedence over OAuth.
    model:
        Model identifier.  Defaults to ``claude-sonnet-4-6`` (cost-driven V0
        default per spec § 6).
    max_retries:
        Passed directly to the SDK.  Default 2 gives two retries on 429/5xx
        with exponential back-off.
    """

    # OAuth Bearer tokens (Pro/Max subscription) are rate-limited more
    # aggressively than API keys — Anthropic protects the Claude Code
    # interactive experience from agentic burst patterns. To stay
    # under the per-minute cap, OAuth-mode clients self-throttle to one
    # call every _OAUTH_MIN_CALL_INTERVAL_S, and bump max_retries so
    # the SDK can absorb whatever 429s slip through. Operator-observed
    # rate limit on the first claude-code run vs HTB 10.129.244.208;
    # rebenched once the throttle was in place.
    _OAUTH_MIN_CALL_INTERVAL_S: float = 2.0
    _OAUTH_MAX_RETRIES: int = 5

    # Claude Pro/Max OAuth only serves the PREMIUM models (Sonnet/Opus) when
    # the request identifies as Claude Code: the FIRST system block must be
    # this exact identity string. Without it Anthropic gates premium models
    # behind a MISLEADING 429 ``rate_limit_error`` (Haiku is served either
    # way) — empirically reproduced: a 16-token Sonnet call 429s with no
    # identity block, succeeds with it. Prepending it unlocks Sonnet/Opus on
    # the subscription with no API key (same pattern aider / opencode use).
    # API-key mode does NOT prepend it — the real API needs no identity gate.
    _CLAUDE_CODE_IDENTITY: str = (
        "You are Claude Code, Anthropic's official CLI for Claude."
    )

    def __init__(
        self,
        api_key: str | None = None,
        model: str = "claude-sonnet-4-6",
        max_retries: int = 2,
        thinking: Literal["adaptive", "disabled"] = "disabled",
    ) -> None:
        self._model = model
        # None = no call yet (don't throttle on the very first complete()).
        # A float once we've recorded our first request — t=0.0 is a valid
        # value when tests inject a frozen monotonic clock.
        self._last_call_monotonic: float | None = None
        # Auth precedence: explicit api_key > OAuth from Claude Code creds.
        # Blank-string api_key is treated as missing — that's what a /config
        # form sends when the user leaves the field empty.
        if api_key:
            self._client = anthropic.Anthropic(api_key=api_key, max_retries=max_retries)
            self._auth_mode: Literal["api_key", "oauth"] = "api_key"
            self._min_call_interval_s: float = 0.0
        else:
            oauth_token = _read_oauth_token_from_credentials_file(
                _claude_credentials_path(),
            )
            if oauth_token is None:
                raise RuntimeError(
                    "No Anthropic API key provided and no OAuth credentials "
                    "found at ~/.claude/.credentials.json. Either pass "
                    "api_key=... or run `claude /login` to authenticate "
                    "via your Claude Pro/Max subscription."
                )
            self._client = anthropic.Anthropic(
                auth_token=oauth_token,
                max_retries=self._OAUTH_MAX_RETRIES,
            )
            self._auth_mode = "oauth"
            self._min_call_interval_s = self._OAUTH_MIN_CALL_INTERVAL_S
        self._thinking_default = thinking

    def _throttle_if_needed(self) -> None:
        """Sleep just enough to keep request rate under the OAuth burst cap.

        No-op when min_call_interval_s == 0 (API-key mode). Uses monotonic
        clock so wall-clock changes don't disrupt timing."""
        if self._min_call_interval_s <= 0:
            return
        now = time.monotonic()
        if self._last_call_monotonic is not None:
            elapsed = now - self._last_call_monotonic
            if elapsed < self._min_call_interval_s:
                time.sleep(self._min_call_interval_s - elapsed)
        self._last_call_monotonic = time.monotonic()

    @property
    def auth_mode(self) -> Literal["api_key", "oauth"]:
        """Which auth path the client is using — surfaced so engagement
        startup can log 'using Claude Pro/Max subscription' vs 'using
        API key billing' (and so cost guard can downweight the budget
        meter when OAuth = no per-token charges)."""
        return self._auth_mode

    def complete(
        self,
        system: str,
        messages: list[Message],
        tools: list[ToolSchema],
        max_tokens: int = 16384,
        thinking: Literal["adaptive", "disabled"] | None = None,
        effort: Literal["low", "medium", "high", "max", "xhigh"] | None = None,
    ) -> Response:
        """Send one round-trip to the Anthropic API and return a parsed response.

        System-prompt caching
        ---------------------
        ``system`` is always wrapped as::

            [{"type": "text", "text": <system>, "cache_control": {"type": "ephemeral"}}]

        This tells Anthropic to cache the system prompt between calls.  The
        first call in a 5-minute window pays 1.25x the normal input token cost
        to write the cache entry; subsequent calls pay 0.1x (a 90 % saving).
        ``Usage.cached_input_tokens`` records the number of tokens served from
        cache (``cache_read_input_tokens`` in the SDK).

        Thinking / effort
        -----------------
        Both parameters are **opt-in**: omitting them (or using the defaults)
        sends *no* corresponding key to the API, which is the correct
        behaviour for standard calls.

        Parameters
        ----------
        system:
            Plain-text system prompt.
        messages:
            Conversation history (our ``Message`` dataclass list).
        tools:
            Available tools.  Empty list → no tools sent.
        max_tokens:
            Hard cap on the response length. Sonnet 4.6 caps at 64K, Opus 4.6
            at 128K; values above ~16K should ideally use streaming (V1).
        thinking:
            ``"adaptive"`` enables Claude's extended reasoning mode.
            ``"disabled"`` omits the ``thinking`` key entirely.
            ``None`` (default) falls back to the per-instance default
            configured via ``ClaudeClient(thinking=...)`` at construction
            time (itself defaulting to ``"disabled"``).
        effort:
            When set, controls thinking depth via ``output_config``.
            ``None`` (default) omits ``output_config`` entirely.

        Raises
        ------
        anthropic.APIError
            All SDK exceptions propagate raw — RateLimitError, BadRequestError,
            APIStatusError, APIConnectionError, etc. The SDK auto-retries 429
            and 5xx with exponential backoff (default ``max_retries=2``); only
            terminal failures reach the caller. The AgentLoop should catch
            ``anthropic.APIError`` to handle them generically.
        """
        # V1: fall back to the per-instance default if no per-call override
        # was given. Callers (CLI) can configure thinking once at construction
        # time; the agent loop's per-call signature stays clean. A per-call
        # complete(thinking=...) still wins for one-off use cases.
        if thinking is None:
            thinking = self._thinking_default

        # --- System prompt with cache_control ---
        # OAuth (subscription) mode must lead with the Claude Code identity
        # block or premium models 429 (see _CLAUDE_CODE_IDENTITY). The
        # cache_control breakpoint stays on the (constant) pentest prompt, so
        # identity + prompt are cached together and the cache still hits.
        system_payload: list[dict[str, Any]] = []
        if self._auth_mode == "oauth":
            system_payload.append(
                {"type": "text", "text": self._CLAUDE_CODE_IDENTITY}
            )
        system_payload.append(
            {
                "type": "text",
                "text": system,
                "cache_control": {"type": "ephemeral"},
            }
        )

        # --- Message translation + cache_control on the last block ---
        # Anthropic caches everything before the cache_control breakpoint.
        # Tagging the LAST content block of the LAST message means the full
        # prefix (system + tools + entire conversation history up to here)
        # is cached on the next call — massive saving on long ReAct loops
        # where the suffix grows by 1 tool_result per step but everything
        # before stays identical.
        sdk_messages: list[dict[str, Any]] = [_message_to_sdk(m) for m in messages]
        if sdk_messages and sdk_messages[-1]["content"]:
            sdk_messages[-1]["content"][-1]["cache_control"] = {"type": "ephemeral"}

        # --- Build keyword arguments dynamically ---
        kwargs: dict[str, Any] = {
            "model": self._model,
            "max_tokens": max_tokens,
            "system": system_payload,
            "messages": sdk_messages,
        }

        # Tools — only pass when non-empty; tag the LAST tool with
        # cache_control so the entire tools array (~6-8K tokens for the
        # 15-tool registry) is cached between calls.
        if tools:
            tool_dicts: list[dict[str, Any]] = [
                {
                    "name": t.name,
                    "description": t.description,
                    "input_schema": t.input_schema,
                }
                for t in tools
            ]
            tool_dicts[-1]["cache_control"] = {"type": "ephemeral"}
            kwargs["tools"] = tool_dicts

        # Thinking — only pass when caller opted in
        if thinking == "adaptive":
            kwargs["thinking"] = {"type": "adaptive"}

        # Effort — only pass when provided
        if effort is not None:
            kwargs["output_config"] = {"effort": effort}

        # --- Rate-limit throttle (OAuth mode only) ---
        self._throttle_if_needed()

        # --- API call ---
        # The SDK ships full type stubs and resolves **kwargs correctly via
        # its overloaded create() signatures, so no type: ignore is needed.
        sdk_response = self._client.messages.create(**kwargs)

        # --- Parse content blocks ---
        content: list[ContentBlock] = []
        for block in sdk_response.content:
            if block.type == "text":
                content.append(TextBlock(text=block.text))
            elif block.type == "tool_use":
                content.append(
                    ToolUseBlock(
                        id=block.id,
                        name=block.name,
                        input=dict(block.input),
                    )
                )
            # thinking / redacted_thinking blocks are intentionally dropped —
            # the agent loop does not need them and they contain raw reasoning.

        # --- Parse usage ---
        # Anthropic's `input_tokens` EXCLUDES cache_read + cache_creation,
        # whereas CostGuard (and the OpenAI-compat client) treat input_tokens
        # as the grand TOTAL it then nets the cache out of. Normalize to the
        # grand total here so the budget guard bills fresh tokens instead of
        # ~$0 whenever prompt caching is active. (v5.5-audit C2.)
        sdk_usage = sdk_response.usage
        cached_in = int(getattr(sdk_usage, "cache_read_input_tokens", None) or 0)
        cache_write = int(getattr(sdk_usage, "cache_creation_input_tokens", None) or 0)
        usage = Usage(
            input_tokens=sdk_usage.input_tokens + cached_in + cache_write,
            output_tokens=sdk_usage.output_tokens,
            cached_input_tokens=cached_in,
            cache_write_input_tokens=cache_write,
        )

        return Response(
            content=content,
            stop_reason=_parse_stop_reason(sdk_response.stop_reason),
            usage=usage,
        )
