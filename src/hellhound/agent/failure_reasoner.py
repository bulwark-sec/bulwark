"""MAX-4 failure reasoner — when an INFORMATIVE tool failure happens, run a
short LLM pass that diagnoses WHY it failed and names the single most promising
DIFFERENT next action, returned as a concise observation the AgentLoop prepends
inline so the agent reads it on its very next turn.

Conservative by design: it only fires on failures the vault-pulse classifier
(:func:`classify_failure`) already recognises as informative, and the loop
reasons at most once per distinct ``(intent, target)`` so retries of the same
dead-end never re-spend tokens. Best-effort, like the chain reasoner: any LLM
error yields ``None`` (no observation) and never raises.
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from hellhound.agent.failure_capture import classify_failure
from hellhound.llm.base import LLMClient, Message, TextBlock, Usage

# Static system prompt at module scope so Claude prompt-caching reuses it across
# calls within a session (same trick as chain_reasoner's CHAIN_SYSTEM_PROMPT).
FAILURE_REASONER_SYSTEM_PROMPT = """\
You are a senior pentester. A tool just FAILED during an authorized engagement.

You are given the KNOWN STATE of the target (already-discovered hosts, open
service ports, tech stack, and confirmed findings). Treat it as ground truth:
it reflects what has ALREADY been verified and OVERRIDES the surface reading of
a single failed call.

Diagnose the most likely REASON this specific call failed, then name the single
most promising DIFFERENT next action.

RULES:
- Cross-check against KNOWN STATE first. If it contradicts the failure's surface
  reading — e.g. a port the call treats as filtered is a known-open service, or
  the vector already produced a finding — SAY SO, and do NOT advise abandoning a
  path the known state shows is productive (a single failed probe variant is not
  evidence a known-open service is closed).
- Phrase tentatively ("may be", "consider", "likely") — this is a hypothesis to
  weigh, not a verdict.
- Be concrete and tactical. Do not restate the command. 2-3 sentences max.
- If genuinely uninformative, say so in one line.
"""

# Cap the failed-output excerpt fed to the LLM so a noisy dump can't blow the
# prompt budget.
_OUTPUT_EXCERPT_CHARS = 1200

# Max output tokens for the (deliberately short) reasoning call. Exported so the
# loop's pre-call budget gate sizes the same estimate.
REASONER_MAX_TOKENS = 512


# Informative failure markers the vault-pulse classifier does NOT key on (it
# gates the execute branch on a curated binary list, so a raw curl timeout or a
# failed `python3` exploit slips through). The reasoner casts a slightly wider
# net so those still get ONE diagnosis — covers the "target went unreachable
# mid-run" / timeout / connection-refused cases the smarthire.htb run hit.
_SECONDARY_FAILURE_MARKERS: tuple[str, ...] = (
    "connection refused", "could not resolve", "no route to host",
    "timed out", "connection timeout", "permission denied",
    "scope violation", " 403 ", " 500 ", " 502 ", " 503 ",
)


def should_reason(
    *, name: str, args: dict[str, Any], content: str, is_error: bool
) -> tuple[str, str] | None:
    """Conservative gate: return ``(intent, target)`` for a failure worth ONE
    reasoning pass, else ``None``.

    Primary gate = the vault-pulse classifier (hydra all-failed, an execute on a
    recognised binary hitting an access-denied marker, an HTTP 401/403 on an
    auth path, a sqlmap not-injectable verdict). Secondary gate (reasoner-only —
    it does NOT change ``capture_failure``) widens to ANY failed ``execute``
    whose output carries an informative marker, so a raw curl timeout, a failed
    python exploit, or a 'target unreachable' also gets reasoned about once
    (deduped per binary by the loop).
    """
    primary = classify_failure(name=name, args=args, content=content, is_error=is_error)
    if primary is not None:
        return primary
    if name == "execute" and is_error and content:
        low = content.lower()
        if any(m in low for m in _SECONDARY_FAILURE_MARKERS):
            cmd = str(args.get("cmd", "")).strip()
            binary = cmd.split()[0].rsplit("/", 1)[-1] if cmd else "cmd"
            return (f"execute_{binary}", binary)
    return None


def reason_failure(
    *,
    name: str,
    args: dict[str, Any],
    content: str,
    intent: str,
    target: str,
    llm: LLMClient,
    target_context: str = "",
    on_usage: Callable[[Usage], None] | None = None,
) -> str | None:
    """One short LLM pass over an informative failure.

    ``target_context`` is the KNOWN STATE of the target (open ports / services /
    findings, e.g. a serialized vault summary) — supplied so the model diagnoses
    against reality instead of from the single failed output in a vacuum (which
    led it to call a known-open SMB port a "dead end" in field testing).

    Returns a formatted observation block to prepend to the tool result, or
    ``None`` on any error / refusal (best-effort — never raises). ``on_usage``,
    when provided, is invoked with the call's Usage so the caller can charge it
    to the cost guard; it is not called when the LLM raises or returns nothing.
    """
    excerpt = content.strip()[:_OUTPUT_EXCERPT_CHARS]
    known = target_context.strip() or "(nothing recorded yet)"
    user_block = (
        "KNOWN STATE OF TARGET (ground truth — trust this over the failure below):\n"
        f"{known}\n\n"
        f"FAILED CALL:\nTOOL: {name}\nTARGET: {target}\nFAILED OUTPUT:\n{excerpt}\n"
    )
    messages = [Message(role="user", content=[TextBlock(text=user_block)])]

    try:
        response = llm.complete(
            system=FAILURE_REASONER_SYSTEM_PROMPT,
            messages=messages,
            tools=[],
            max_tokens=REASONER_MAX_TOKENS,
        )
    except Exception:
        return None

    if on_usage is not None:
        on_usage(response.usage)

    # A refusal carries refusal TEXT, not a diagnosis — never inject it as an
    # observation (the agent would read "I can't help with that" as tactical
    # advice). Best-effort: treat it as no observation.
    if response.stop_reason == "refusal":
        return None

    text = _extract_text(response.content).strip()
    if not text:
        return None
    return f"⚠️ [FAILURE REASONER] (intent={intent} target={target})\n{text}"


def _extract_text(content: list[Any]) -> str:
    """Concatenate the response's text blocks; ignore reasoning blocks."""
    out: list[str] = []
    for block in content:
        if getattr(block, "type", None) == "text":
            t = getattr(block, "text", "")
            if t:
                out.append(t)
    return "\n".join(out)
