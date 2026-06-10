"""flag_detect — scan a Vault for HTB-style flag candidates.

HTB flags are 32-hex-char strings stored in user.txt / root.txt on the
target. Once the agent reads the file, the string typically appears in
its vault notes. This scanner finds those strings and classifies each
match as 'high' confidence (clear flag context) or 'low' (bare hex —
operator must verify).

NTLM/LM hashes also match the 32-hex pattern, so the scanner excludes
matches sandwiched between colons (the SAM-dump format
`user:rid:lm:nt:::`).
"""
import re
from dataclasses import dataclass
from typing import Literal

from hellhound.vault import Vault

_HEX32 = re.compile(r"\b([a-f0-9]{32})\b")
_NTLM_HASH_CONTEXT = re.compile(r":[a-f0-9]{32}:[a-f0-9]{32}:")
_FLAG_PATH_HINTS = ("user.txt", "root.txt")


@dataclass(frozen=True)
class FlagCandidate:
    value: str
    source_note: str
    confidence: Literal["high", "low"]
    surrounding_context: str   # up to 200 chars around the match for op review


def scan_vault_for_flags(vault: Vault) -> list[FlagCandidate]:
    """Walk every .md file under vault.root, return flag candidates.

    Same hex value in multiple notes is collapsed to one candidate;
    the highest-confidence occurrence wins.
    """
    by_value: dict[str, FlagCandidate] = {}
    for md_path in sorted(vault.root.rglob("*.md")):
        try:
            body = md_path.read_text(encoding="utf-8")
        except OSError:
            continue
        rel = md_path.relative_to(vault.root).as_posix()
        # NTLM exclusion is applied to the full body (we don't want to
        # walk away from any flag elsewhere in the same file just because
        # the same file also contains a SAM line — but flags found INSIDE
        # the SAM line itself are out).
        for m in _HEX32.finditer(body):
            start, end = m.span()
            # If this exact hex is sandwiched between ':' colons in the
            # SAM-dump format, skip it.
            window = body[max(0, start - 1):min(len(body), end + 1)]
            if (_NTLM_HASH_CONTEXT.search(body[max(0, start - 40):end + 40]) and
                    window.startswith(":") and window.endswith(":")):
                # The whole 80-char window around this match contains the
                # NTLM `:lm:nt:` pattern — likely a SAM line.
                continue
            value = m.group(1)
            # Build surrounding context (60 chars on each side)
            ctx_start = max(0, start - 60)
            ctx_end = min(len(body), end + 60)
            context = body[ctx_start:ctx_end].replace("\n", " ")
            # Determine confidence by checking for flag-path hints in
            # the same file body or in the file's path.
            in_context = any(h in body.lower() for h in _FLAG_PATH_HINTS)
            in_path = any(h in rel.lower() for h in _FLAG_PATH_HINTS)
            confidence: Literal["high", "low"] = "high" if (in_context or in_path) else "low"
            cand = FlagCandidate(
                value=value, source_note=rel,
                confidence=confidence, surrounding_context=context,
            )
            # Dedup: keep highest-confidence occurrence
            prev = by_value.get(value)
            if prev is None or (prev.confidence == "low" and confidence == "high"):
                by_value[value] = cand
    return list(by_value.values())
