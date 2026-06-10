"""MAX-4 planner — a one-shot phase-0 LLM pass that lays out a prioritized
attack tree for the engagement, folded into the agent's opening context so it
starts with a roadmap instead of improvising its first moves.

NOT a second agent: a single text-in / text-out call producing a compact plan.
Best-effort — any LLM error yields ``None`` and the loop simply proceeds
unplanned (no behaviour change).
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from hellhound.llm.base import LLMClient, Message, TextBlock, Usage

# Static system prompt at module scope so Claude prompt-caching reuses it.
PLANNER_SYSTEM_PROMPT = """\
You are the lead planner for an authorized penetration test. Given the
engagement briefing, produce a CONCISE, prioritized attack tree to guide the
operator's autonomous agent: the phases and, under each, the highest-value
branch(es) ordered by likely payoff. This is a starting roadmap, not a script —
the agent adapts as it learns.

RULES:
- Be specific to the target and scope in the briefing; no generic boilerplate.
- One screen maximum. Short markdown: phases as headers, branches as bullets.
- Prefer concrete tools / techniques. Flag the key assumptions to validate first.
- No preamble. Output only the plan.
"""

# Max output tokens for the planning call. Exported so the loop's pre-call
# budget gate sizes the same estimate.
PLANNER_MAX_TOKENS = 1536


def generate_plan(
    objective: str,
    *,
    llm: LLMClient,
    on_usage: Callable[[Usage], None] | None = None,
) -> str | None:
    """Run the phase-0 planning pass.

    Returns the attack-tree markdown to fold into the opening context, or
    ``None`` on any error / empty response / refusal (best-effort — never
    raises). ``on_usage``, when provided, is invoked with the call's Usage so
    the caller can charge it to the cost guard; it is NOT called when the LLM
    raises or returns nothing.
    """
    messages = [
        Message(role="user", content=[TextBlock(text=f"ENGAGEMENT BRIEFING:\n{objective}")])
    ]
    try:
        response = llm.complete(
            system=PLANNER_SYSTEM_PROMPT,
            messages=messages,
            tools=[],
            max_tokens=PLANNER_MAX_TOKENS,
        )
    except Exception:
        return None

    if on_usage is not None:
        on_usage(response.usage)

    # A refusal carries refusal TEXT, not a plan — never fold it into the
    # agent's opening context as the attack roadmap.
    if response.stop_reason == "refusal":
        return None

    text = _extract_text(response.content).strip()
    return text or None


def format_plan_block(plan: str) -> str:
    """Wrap the raw plan in a labelled block for the agent's opening context."""
    return (
        "[ATTACK PLAN — generated at engagement start; a roadmap, adapt as you learn]\n"
        f"{plan}"
    )


def _extract_text(content: list[Any]) -> str:
    """Concatenate the response's text blocks; ignore reasoning blocks."""
    out: list[str] = []
    for block in content:
        if getattr(block, "type", None) == "text":
            t = getattr(block, "text", "")
            if t:
                out.append(t)
    return "\n".join(out)
