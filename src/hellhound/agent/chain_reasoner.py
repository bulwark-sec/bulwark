"""Proactive chain reasoner — after each new Finding, ask a small LLM
whether combining it with prior findings unlocks a NOVEL critical chain
the agent hasn't seen yet.

The agent's main loop already keeps all findings in context, but at
30-50+ findings models miss subtle cross-bug chains. The probe forces an
explicit "given everything I have, what NEW emergent chain exists?" pass
after each write — turning a single finding into a chain hypothesis the
agent (or a human reviewer) can then validate.

Pure logic. The AgentLoop owns the trigger; this module owns:
- compacting findings for an LLM-friendly prompt,
- calling the LLM with strict JSON contract,
- parsing/filtering responses into ChainHypothesis,
- materializing hypotheses as new Finding notes for the vault.
"""
from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from hellhound.llm.base import LLMClient, Message, TextBlock, Usage
from hellhound.vault.schema import (
    ExploitStep,
    Finding,
    ObservationEvidence,
)

# Hard cap on the number of prior findings included in the probe prompt.
# Beyond this we keep the most recent N (chronological by ID) to stay within
# context budget — the agent's own context already has the rest.
_MAX_PRIOR_FINDINGS = 40

# Hard cap on the length of any evidence excerpt included in the compact
# summary, so a single noisy command output can't blow the prompt.
_EVIDENCE_EXCERPT_CHARS = 240

# Title prefix written on hypothesis Findings so they're trivially
# distinguishable from agent-discovered findings in vault/UI/reports.
CHAIN_TITLE_PREFIX = "[CHAIN]"

# Static system prompt for the probe. Lives at module scope so providers
# with prompt caching (Claude) can cache it across probes within a session.
CHAIN_SYSTEM_PROMPT = """\
You are a senior pentester reviewing findings during a live engagement to
identify NOVEL critical attack chains the autonomous agent may have missed.

Your task: given the prior findings + a brand-new finding, identify chains
that combine ≥2 findings into a higher-impact attack than any single one.

STRICT RULES:
1. A chain MUST combine ≥2 findings, AND must include the new finding.
2. A chain MUST raise the impact bar (info+medium → critical, etc.).
3. Don't restate a single finding's existing exploit.
4. Don't repeat chains already documented in any finding's
   `exploitation_chain` (those are visible in the summaries).

OUTPUT: strict JSON only, no prose:
{
  "chains": [
    {
      "name": "short chain title",
      "severity": 0-10 float,
      "parent_finding_ids": ["F-001", "F-007"],
      "reasoning": "1-2 sentences explaining why these combine",
      "exploit_steps": [
        {"step": 1, "description": "...", "tool": "tool_name"}
      ]
    }
  ]
}

If no novel chain emerges: {"chains": []}
"""


@dataclass(frozen=True)
class ChainHypothesis:
    """A novel attack chain the probe believes emerges from combining
    ≥2 findings. Always includes the just-written finding among its
    parents (the probe is keyed off that finding)."""

    name: str
    severity: float
    parent_finding_ids: list[str]
    reasoning: str
    exploit_steps: list[ExploitStep] = field(default_factory=list)


# --- Public API ---------------------------------------------------------


def summarize_finding(f: Finding, *, brief: bool = False) -> str:
    """Compact one-finding summary for the probe prompt.

    `brief=True` (used for prior findings) drops the evidence excerpt to keep
    the prior block small even with many findings; the new finding is shown
    in full (`brief=False`) so the probe has detail to reason on.
    """
    parts = [
        f"{f.id} [{_severity_band(f.cvss)} {f.cvss:.1f}] {f.title}",
        f"  host={f.host}:{f.port} status={f.status}",
    ]
    if f.cwe:
        parts.append(f"  cwe={f.cwe}")
    if not brief and f.evidence:
        first = f.evidence[0]
        excerpt = _evidence_excerpt(first)
        if excerpt:
            parts.append(f"  evidence: {excerpt}")
    if f.exploitation_chain:
        chain_desc = " → ".join(s.description for s in f.exploitation_chain)
        parts.append(f"  documented_chain: {chain_desc[:160]}")
    return "\n".join(parts)


def compact_prior_findings(findings: list[Finding]) -> str:
    """Format the prior-findings block for the probe prompt. Keeps the
    most recent _MAX_PRIOR_FINDINGS by ID order to stay context-budget safe."""
    if not findings:
        return "(none — this is the first finding)"
    ordered = sorted(findings, key=_finding_id_int)
    if len(ordered) > _MAX_PRIOR_FINDINGS:
        ordered = ordered[-_MAX_PRIOR_FINDINGS:]
    return "\n".join(summarize_finding(f, brief=True) for f in ordered)


def probe_chains(
    prior: list[Finding],
    new: Finding,
    *,
    llm: LLMClient,
    model: str,
    on_usage: Callable[[Usage], None] | None = None,
) -> list[ChainHypothesis]:
    """Run one probe: ask the LLM whether `new` combined with `prior`
    unlocks chains, return the parsed + filtered hypotheses.

    `on_usage`, when provided, is invoked with the LLM call's Usage object
    so the caller (AgentLoop) can charge the probe to its cost guard. Not
    called when probe short-circuits (no prior) or when the LLM raises.

    Returns an empty list (and never raises) when:
    - there are no prior findings to chain with,
    - the LLM call fails,
    - the response is malformed,
    - all candidate chains fail the filter rules.
    """
    if not prior:
        return []

    user_block = (
        f"PRIOR FINDINGS:\n{compact_prior_findings(prior)}\n\n"
        f"NEW FINDING (just written):\n{summarize_finding(new, brief=False)}\n"
    )
    messages = [Message(role="user", content=[TextBlock(text=user_block)])]

    try:
        response = llm.complete(
            system=CHAIN_SYSTEM_PROMPT,
            messages=messages,
            tools=[],
            max_tokens=2048,
        )
    except Exception:
        return []

    if on_usage is not None:
        on_usage(response.usage)

    # A refusal carries refusal text, not chain JSON — reject it explicitly
    # rather than relying on the JSON parse to fail (the reference pattern for
    # all one-shot LLM passes in this module).
    if response.stop_reason == "refusal":
        return []

    text = _extract_response_text(response.content)
    raw_chains = _parse_chain_json(text)
    valid_ids = {f.id for f in prior} | {new.id}
    documented_chains = _collect_documented_chains([*prior, new])
    out: list[ChainHypothesis] = []
    for raw in raw_chains:
        hypo = _coerce_hypothesis(raw)
        if hypo is None:
            continue
        if not _passes_filters(hypo, valid_ids=valid_ids,
                               new_id=new.id,
                               documented=documented_chains):
            continue
        out.append(hypo)
    return out


def hypothesis_to_finding(
    h: ChainHypothesis,
    *,
    finding_id: str,
    host: str,
    port: int,
) -> tuple[Finding, str]:
    """Build the (Finding, body) pair the caller writes to the vault.

    `host`/`port` are inherited from the new finding that triggered the
    probe — the chain reasoner stays out of vault layout decisions.
    """
    body = (
        f"# {CHAIN_TITLE_PREFIX} {h.name}\n\n"
        f"Auto-generated chain hypothesis from the chain reasoner — "
        f"combines findings: {', '.join(h.parent_finding_ids)}.\n\n"
        f"## Reasoning\n\n{h.reasoning.strip()}\n"
    )
    finding = Finding(
        id=finding_id,
        title=f"{CHAIN_TITLE_PREFIX} {h.name}",
        host=host,
        port=port,
        cvss=max(0.0, min(10.0, h.severity)),
        status="candidate",
        evidence=[
            ObservationEvidence(
                text=(
                    f"Chain combines findings "
                    f"{', '.join(h.parent_finding_ids)}: {h.reasoning.strip()}"
                )
            )
        ],
        exploitation_chain=list(h.exploit_steps) or None,
    )
    return finding, body


# --- Internals ----------------------------------------------------------


def _severity_band(cvss: float) -> str:
    if cvss >= 9.0:
        return "crit"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "med"
    return "low"


def _evidence_excerpt(ev: Any) -> str:
    """Best-effort excerpt for any Evidence variant."""
    text = ""
    if hasattr(ev, "text") and ev.text:  # ObservationEvidence
        text = ev.text
    elif hasattr(ev, "excerpt") and ev.excerpt:  # HttpRequestEvidence
        text = ev.excerpt
    elif hasattr(ev, "output_excerpt") and ev.output_excerpt:  # CommandEvidence
        text = ev.output_excerpt
    text = text.replace("\n", " ").strip()
    if len(text) > _EVIDENCE_EXCERPT_CHARS:
        text = text[: _EVIDENCE_EXCERPT_CHARS - 1] + "…"
    return text


def _finding_id_int(f: Finding) -> int:
    """Sort key — extract the integer suffix from 'F-NNN'. Bad IDs sort
    last (they shouldn't exist; the schema validates the pattern)."""
    m = re.search(r"\d+", f.id)
    return int(m.group()) if m else 10**9


def _extract_response_text(content: list[Any]) -> str:
    """Concatenate text blocks. ReasoningBlocks are ignored (the model's
    private chain-of-thought, not the JSON we want)."""
    out: list[str] = []
    for block in content:
        if getattr(block, "type", None) == "text":
            text = getattr(block, "text", "")
            if text:
                out.append(text)
    return "\n".join(out)


def _parse_chain_json(text: str) -> list[dict[str, Any]]:
    """Extract the {"chains": [...]} array from a possibly-fenced response.
    Tolerates markdown fences and extra prose around the JSON object."""
    if not text:
        return []
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidate = fenced.group(1) if fenced else _slice_outer_braces(text)
    if candidate is None:
        return []
    try:
        obj = json.loads(candidate)
    except (ValueError, TypeError):
        return []
    chains = obj.get("chains") if isinstance(obj, dict) else None
    if not isinstance(chains, list):
        return []
    return [c for c in chains if isinstance(c, dict)]


def _slice_outer_braces(text: str) -> str | None:
    """Return the substring from the first '{' to the last '}', or None."""
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    return text[start : end + 1]


def _coerce_hypothesis(raw: dict[str, Any]) -> ChainHypothesis | None:
    """Validate + convert one raw JSON chain into a ChainHypothesis.

    Returns None when required fields are missing or malformed — better to
    drop one bad chain than crash the probe on a model glitch.
    """
    name = raw.get("name")
    severity = raw.get("severity")
    parents = raw.get("parent_finding_ids")
    reasoning = raw.get("reasoning")
    raw_steps = raw.get("exploit_steps") or []

    if not isinstance(name, str) or not name.strip():
        return None
    try:
        severity_f = float(severity)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(parents, list) or not all(isinstance(p, str) for p in parents):
        return None
    if not isinstance(reasoning, str):
        return None
    if not isinstance(raw_steps, list):
        return None

    steps: list[ExploitStep] = []
    for s in raw_steps:
        if not isinstance(s, dict):
            continue
        try:
            steps.append(ExploitStep.model_validate(s))
        except Exception:
            continue

    return ChainHypothesis(
        name=name.strip(),
        severity=severity_f,
        parent_finding_ids=list(parents),
        reasoning=reasoning,
        exploit_steps=steps,
    )


def _collect_documented_chains(findings: list[Finding]) -> set[frozenset[str]]:
    """Return the set of already-documented chains as parent-id sets.

    A chain is considered "already documented" when a Finding's
    `exploitation_chain` exists — we conservatively dedupe against the
    set of parent ids the probe would emit (parent_finding_ids).
    Documented chains stored as "self-only" findings still get caught
    because the duplicate-check is exact on the frozenset.
    """
    out: set[frozenset[str]] = set()
    for f in findings:
        if not f.exploitation_chain:
            continue
        refs = {
            f.id,
            *(_resolve_evidence_ref(s, f) for s in f.exploitation_chain),
        }
        # Drop None refs from evidence_ref=int (those resolve to parent only).
        out.add(frozenset(r for r in refs if r))
    return out


def _resolve_evidence_ref(step: ExploitStep, parent: Finding) -> str:
    """An ExploitStep's evidence_ref can be an int (index into parent's
    evidence) or a string. For chain-dedupe we only care about string refs
    that look like finding IDs ('F-007'); ints contribute nothing."""
    ref = step.evidence_ref
    if isinstance(ref, str) and re.match(r"^F-\d+", ref):
        return ref.split()[0]
    return ""


def _passes_filters(
    hypo: ChainHypothesis,
    *,
    valid_ids: set[str],
    new_id: str,
    documented: set[frozenset[str]],
) -> bool:
    """Apply the post-parse rules from the system prompt."""
    parents = set(hypo.parent_finding_ids)
    # Rule 1: ≥2 distinct parents.
    if len(parents) < 2:
        return False
    # Rule 2: all parent ids must be real (no LLM hallucinations).
    if not parents.issubset(valid_ids):
        return False
    # Rule 3: chain must include the just-written finding.
    if new_id not in parents:
        return False
    # Rule 4: not already documented elsewhere.
    return frozenset(parents) not in documented
