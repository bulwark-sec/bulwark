"""tool_helpers · _common helpers (split out of the 1139-line module)."""
import re
from pathlib import Path
from typing import Any

from hellhound.data.cve_catalog import known_components
from hellhound.sandbox import Sandbox
from hellhound.vault import Credential, Finding, Frontmatter, Host, Service

_PROFILE_RANK = {"paranoid": 0, "stealth": 1, "normal": 2, "loud": 3}

def _profile_rank(profile: str) -> int:
    """Rank a stealth profile from most-restrictive (paranoid=0) to most-permissive (loud=3)."""
    if profile not in _PROFILE_RANK:
        raise ValueError(f"unknown stealth profile: '{profile}'")
    return _PROFILE_RANK[profile]

def _requires_profile_min(min_profile: str, current_profile: str) -> bool:
    """Return True if `current_profile` is at least as permissive as `min_profile`.

    Used by tool dispatch to gate heavy / loud tools out of stealth / paranoid mode.
    A tool with min=`normal` runs in normal+loud, but is refused in stealth+paranoid.
    """
    return _profile_rank(current_profile) >= _profile_rank(min_profile)

def _lessons_path_for() -> Path:
    """Default lessons.jsonl location: alongside the engagements directory.

    Resolves to <project-root>/engagements/lessons.jsonl. Tests monkeypatch
    this for isolation.
    """
    return Path("engagements") / "lessons.jsonl"

def _format_past_attack_memory_block(matches: list[dict[str, Any]]) -> str:
    """Format the auto-inject block appended to write_note results."""
    if not matches:
        return ""
    lines = [
        "",
        "PAST-ATTACK MEMORY: "
        f"{len(matches)} lesson(s) match this stack (Jaccard >= 0.34):",
        "",
    ]
    for m in matches:
        lines.append(
            f"{m['lesson_id']} (engagement {m['engagement']}, "
            f"Jaccard={m['jaccard']}):"
        )
        lines.append(f"  Chain: {m['chain']}")
        if m.get("key_steps"):
            lines.append(f"  Key steps: {m['key_steps']}")
        lines.append("")
    lines.append("Source: engagements/lessons.jsonl")
    return "\n".join(lines)

class _NullAudit:
    """No-op audit sink — used when dispatch_tool is called without an audit log."""

    def append(self, _event: dict[str, Any]) -> None:
        pass

_KIND_TO_MODEL: dict[str, type[Frontmatter]] = {
    "finding": Finding,
    "host": Host,
    "service": Service,
    "credential": Credential,
}

# `raw` = all of notes/, including subdirs. `tried` = the notes/tried/
# sub-counter for v3.10 Layer 1 (pulse suffix). The two overlap by
# design — `raw` is coarse, `tried` is the precise indicator the agent
# uses to see "how many dead-ends have I already recorded".

_KIND_TO_SUBDIR: dict[str, str] = {
    "finding": "findings",
    "host": "hosts",
    "service": "services",
    "credential": "creds",
    "raw": "notes",
    "tried": "notes/tried",
}

# How many chars of body to include in `recall` results per hit.

_RECALL_SNIPPET_CHARS = 320

# Top N findings (by CVSS desc) included verbatim in vault_summary.

_SUMMARY_TOP_FINDINGS = 5
# Cap on hosts in vault_summary. Without this, a subfinder run that
# discovered 200 subdomains would dump all 200 host entries into every
# vault_summary call — 30K+ tokens on a tool the agent calls ~10x/run.
# Ranked alive-first → tech_stack-richest → most-recently-touched.

_SUMMARY_TOP_HOSTS = 30

# HTTP body preview cap. Anything longer is truncated; body_truncated=True
# tells the LLM there's more it didn't see.

_CAPTURE_HINT_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "private_key",
     "a private key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*"),
     "jwt", "a JWT"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "aws_key", "an AWS access key id"),
    (re.compile(r"(?i)\bAuthorization:\s*Bearer\s+\S"), "bearer",
     "a bearer token"),
    (re.compile(r"(?i)\b(?:password|passwd|pwd)\s*[=:]\s*\S"), "password",
     "a hardcoded password"),
    (re.compile(r"(?i)\bjdbc:[a-z0-9]+://\S"), "db_uri",
     "a database connection string"),
]

def _capture_hints(result_text: str, *, fired: set[str] | None) -> str:
    """Return a one-line write_note nudge if output looks like a secret.

    Each category fires at most once per engagement when `fired` is a set
    (the category name is recorded there); pass fired=None to disable
    dedup. Empty string means nothing high-signal was found.
    """
    found: list[str] = []
    for pattern, category, label in _CAPTURE_HINT_PATTERNS:
        if fired is not None and category in fired:
            continue
        if pattern.search(result_text):
            found.append(label)
            if fired is not None:
                fired.add(category)
    if not found:
        return ""
    return (
        f"\n[CAPTURE] output looks like it contains {', '.join(found)}. "
        "If proven, record it now: write_note(kind='finding', "
        "status='confirmed', evidence=[...]) — don't lose it to context."
    )

def _capture_hints_for(text: str, sandbox: Sandbox | None) -> str:
    """_capture_hints with the per-engagement dedup set pulled off the sandbox."""
    fired = sandbox._capture_hint_fired if sandbox is not None else None
    if not isinstance(fired, set):  # MagicMock sandbox in tests → not a set
        fired = None
    return _capture_hints(text, fired=fired)

def _normalize_finding_title(title: str) -> str:
    """Lowercase + collapse whitespace + strip punctuation for dedup matching."""
    return re.sub(r"\s+", " ", re.sub(r"[^\w\s]", "", title.lower())).strip()

def _cve_result_to_dict(result: Any) -> dict[str, Any]:
    """Serialize a LookupResult (dataclass) into the JSON-friendly shape
    the agent reads. We don't import LookupResult statically to keep the
    dispatch path side-effect-free (agent.tools imports get heavy fast)."""
    out: dict[str, Any] = {
        "component": result.component,
        "queried_version": result.queried_version,
        "component_known": result.component_known,
        "version_unknown": result.version_unknown,
        "matches": [
            {
                "cve_id": m.cve_id,
                "severity": m.severity,
                "summary": m.summary,
                "affected_at_least": m.affected_at_least,
                "affected_below": m.affected_below,
                "fixed_in": m.fixed_in,
                "poc_pointer": m.poc_pointer,
                # Optional pointers — surfaced when present so the agent
                # can pivot directly to searchsploit / metasploit, and the
                # report engine can timestamp the CVE.
                "exploit_pointer": m.exploit_pointer,
                "published_at": m.published_at,
            }
            for m in result.matches
        ],
    }
    if not result.component_known:
        out["hint"] = (
            f"Component {result.component!r} not in the catalog. Known: "
            + ", ".join(known_components())
        )
    return out


# === v3.10 Layer 2 — tool enrichment ====================================

# Tools that receive a VAULT CONTEXT header before their natural response.
