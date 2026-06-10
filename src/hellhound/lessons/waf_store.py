"""WAF-bypasses lessons store — cross-engagement memory of which bypass
technique works against which WAF.

Separate from the main lessons store because the matching key is
different: lessons are keyed by tech-stack overlap; bypasses are keyed
by ``(waf_signature, payload_kind)``. Same on-disk shape though —
append-only JSONL, one entry per line.

The waf_bypass_cascade engine-step writes a row on every successful
bypass; on the next engagement, the same step queries this store first
(before iterating the cascade again) and tries the remembered technique
straight away — the agent literally gets faster the more WAFs it has
seen.
"""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class WafBypass:
    """One remembered (WAF, technique) pair from a past engagement."""

    waf_signature: str
    # Technique id from waf_bypass.BYPASS_TECHNIQUES, e.g. "double_url_encode".
    technique: str
    # Coarse payload class so the same WAF can have different remembered
    # bypasses for SQLi vs XSS vs cmdi vs LFI.
    payload_kind: str
    # Concrete payload that succeeded; the next engagement can mimic the
    # shape (not the exact value, the bypass might be input-agnostic).
    example_payload: str
    engagement: str
    ts: str  # ISO-8601 UTC

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WafBypass:
        return cls(
            waf_signature=data["waf_signature"],
            technique=data["technique"],
            payload_kind=data["payload_kind"],
            example_payload=data["example_payload"],
            engagement=data["engagement"],
            ts=data["ts"],
        )


def load_waf_bypasses(path: Path) -> list[WafBypass]:
    """Return every parseable WafBypass row in ``path``.

    A missing file is treated as an empty store. A line that fails to
    parse is dropped silently — one bad row must not make the whole
    history disappear.
    """
    if not path.exists():
        return []
    out: list[WafBypass] = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
        except ValueError:
            continue
        try:
            out.append(WafBypass.from_dict(row))
        except (KeyError, TypeError):
            continue
    return out


def write_waf_bypass(path: Path, bypass: WafBypass) -> None:
    """Append one WafBypass row to ``path`` (creates the file + parents)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a") as f:
        f.write(json.dumps(bypass.to_dict()) + "\n")


def recall_bypass(
    path: Path, *, waf_signature: str, payload_kind: str,
) -> WafBypass | None:
    """Return the FRESHEST remembered bypass for ``(waf, kind)``, or None.

    Freshest = lexicographic max on the ISO-8601 ``ts`` field. The agent
    tries this technique first on the next encounter with the same WAF;
    on failure, the cascade resumes from the next technique in the
    catalog.
    """
    candidates = [
        b for b in load_waf_bypasses(path)
        if b.waf_signature == waf_signature and b.payload_kind == payload_kind
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda b: b.ts)
