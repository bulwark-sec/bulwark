"""Body-structure contracts for vault notes.

The pydantic schema (`vault/schema.py`) governs a note's *frontmatter*. This
module governs its markdown *body*: each note kind declares the sections its
body should contain so a written `.md` reads like a real report entry
(summary / reproduction / impact / remediation …) instead of a free-form
blob.

The lint is deliberately SOFT. `body_lint()` returns human-readable advisory
strings; it never raises and the caller never blocks a write on it. The
warnings are surfaced back to the agent (a nudge to `update_note`) and to the
Vault viewer / INDEX so an operator can see at a glance which notes are
report-ready.

Heading matching is lenient on purpose — any heading level, case-insensitive,
trailing colon stripped, plus a small set of aliases per section — so the
agent isn't punished for writing `### Steps to Reproduce` instead of the
canonical `## Reproduction`.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class BodySection:
    """One expected section of a note body.

    `aliases` are the lowercased heading texts that satisfy this section (the
    canonical name is matched too, no need to repeat it). `required=False`
    sections are documented in the template but never warned about.
    """

    name: str
    required: bool
    hint: str
    aliases: tuple[str, ...] = ()

    def matches(self, heading: str) -> bool:
        h = _norm_heading(heading)
        return h == self.name.lower() or h in self.aliases


# Per-kind body contracts. Keyed by the `kind` the write_note tool accepts
# (raw is intentionally absent — the free-form scratch pad has no contract).
SECTION_SPECS: dict[str, tuple[BodySection, ...]] = {
    "finding": (
        BodySection(
            "Summary", True,
            "one paragraph: what the bug is and where (endpoint/parameter).",
            aliases=("description", "overview"),
        ),
        BodySection(
            "Reproduction", True,
            "numbered steps or the exact PoC request/command to reproduce it.",
            aliases=("steps to reproduce", "repro", "steps", "proof of concept", "poc"),
        ),
        BodySection(
            "Impact", True,
            "what an attacker gains — data, access, blast radius.",
            aliases=("risk",),
        ),
        BodySection(
            "Remediation", True,
            "the concrete fix. (auto-filled from the CWE library when `cwe` is set.)",
            aliases=("fix", "mitigation", "recommendation", "remediation steps"),
        ),
        BodySection(
            "References", False,
            "CVE / CWE / OWASP / vendor advisory links.",
            aliases=("refs", "reference"),
        ),
    ),
    "host": (
        BodySection(
            "Summary", True,
            "what this host is — role, stack, why it matters.",
            aliases=("description", "overview"),
        ),
        BodySection(
            "Attack surface", False,
            "exposed services / entry points worth probing.",
            aliases=("surface", "exposure"),
        ),
        BodySection("Notes", False, "anything else worth recording.", aliases=()),
    ),
    "service": (
        BodySection(
            "Summary", True,
            "what the service is, version, and any immediate signal.",
            aliases=("description", "overview"),
        ),
        BodySection("Notes", False, "anything else worth recording.", aliases=()),
    ),
    "credential": (
        BodySection(
            "Summary", True,
            "where it was found and what it unlocks (service, privilege).",
            aliases=("description", "overview", "context"),
        ),
        BodySection("Notes", False, "anything else worth recording.", aliases=()),
    ),
}


_HEADING_RE = re.compile(r"^[ \t]{0,3}#{1,6}[ \t]+(.+?)[ \t]*$", re.MULTILINE)


def _norm_heading(text: str) -> str:
    """Lowercase, strip, drop a single trailing colon — so `## Summary:` and
    `summary` collapse to the same key."""
    return text.strip().lower().rstrip(":").strip()


def _section_contents(body: str) -> dict[str, str]:
    """Map each heading (normalised) to the text between it and the next
    heading. Later duplicates win, which is fine for lint purposes."""
    out: dict[str, str] = {}
    matches = list(_HEADING_RE.finditer(body))
    for i, m in enumerate(matches):
        name = _norm_heading(m.group(1))
        start = m.end()
        end = matches[i + 1].start() if i + 1 < len(matches) else len(body)
        out[name] = body[start:end].strip()
    return out


def body_lint(kind: str, body: str) -> list[str]:
    """Return advisory warnings about a note body's structure.

    Empty list means the body has every required section, each with content.
    Never raises; unknown kinds (and `raw`) return no warnings.
    """
    spec = SECTION_SPECS.get(kind.lower())
    if not spec:
        return []

    contents = _section_contents(body)
    warnings: list[str] = []
    for section in spec:
        if not section.required:
            continue
        # Find any heading (canonical or alias) that satisfies this section.
        present_key = next((h for h in contents if section.matches(h)), None)
        if present_key is None:
            warnings.append(
                f"missing '## {section.name}' section — {section.hint}"
            )
        elif not contents[present_key]:
            warnings.append(
                f"'## {section.name}' section is empty — {section.hint}"
            )
    return warnings


def body_template(kind: str) -> str:
    """Return a skeleton body for a kind: each section as a heading with its
    hint as a placeholder line. Empty string for kinds without a contract."""
    spec = SECTION_SPECS.get(kind.lower())
    if not spec:
        return ""
    blocks = []
    for section in spec:
        tag = "" if section.required else " (optional)"
        blocks.append(f"## {section.name}{tag}\n{section.hint}")
    return "\n\n".join(blocks) + "\n"
