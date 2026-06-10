"""LLM-summarizer: read an engagement vault → emit draft-lessons.md.

Runs at session.end. The LLM is given a condensed view of the vault
(Host + confirmed Findings) and instructed to extract 1-3 candidate
Lesson entries as YAML-fenced markdown for operator review.

Failure of the LLM call is non-fatal: returns None, no draft, audit-log
records the error. The engagement isn't blocked.
"""
import warnings
from contextlib import suppress
from pathlib import Path

from hellhound.llm import LLMClient, Message, TextBlock
from hellhound.vault import Vault
from hellhound.vault.schema import Finding, Host

DRAFT_FILENAME = "draft-lessons.md"

_SUMMARIZER_PROMPT = """You are summarizing the agent's engagement into 1-3 \
candidate Lesson entries for a cross-engagement memory store.

A Lesson captures a coherent attack chain that reached an outcome (flag, \
privilege escalation, secret obtained). Skip incidental Findings that \
don't tie into an exploitation path.

For each candidate Lesson, emit a YAML block followed by a 1-paragraph \
narrative. Format strictly:

```yaml
id: L-DRAFT-N
signature:
  tech_stack:
    - <component>
    - ...
  ports: [<int>, ...]
  outcome: <e.g. user.txt + root.txt | domain admin | secret obtained>
key_steps:
  - <kebab-case-atom>
  - ...
```

<1-paragraph chain narrative>

---

Repeat for each Lesson. If no chain reached an outcome, output exactly:
"# Draft lessons - no chains to commit."
"""


def _build_summarizer_input(vault: Vault) -> str:
    """Condense the vault into a prompt-friendly view."""
    hosts: list[str] = []
    for rel in vault.list_notes("hosts"):
        with suppress(Exception):
            host_meta, _ = vault.read_note(rel, Host)
            stack = ", ".join(host_meta.tech_stack) or "(no stack)"
            hosts.append(f"- {host_meta.ip or host_meta.hostname}: {stack}")

    findings: list[str] = []
    for rel in vault.list_notes("findings"):
        with suppress(Exception):
            f_meta, _ = vault.read_note(rel, Finding)
            if f_meta.status != "confirmed":
                continue
            ev_first = f_meta.evidence[0] if f_meta.evidence else None
            ev_excerpt = ""
            if ev_first is not None:
                ev_excerpt = (
                    getattr(ev_first, "text", "")
                    or getattr(ev_first, "excerpt", "")
                    or getattr(ev_first, "output_excerpt", "")
                    or ""
                )[:200]
            findings.append(
                f"- {f_meta.id} ({f_meta.cwe or 'CWE-?'}, CVSS {f_meta.cvss}): "
                f"{f_meta.title}\n  evidence: {ev_excerpt}"
            )

    return (
        "## Hosts\n" + "\n".join(hosts) + "\n\n"
        "## Confirmed Findings\n" + "\n".join(findings) + "\n"
    )


def _extract_text(content: list) -> str:  # type: ignore[type-arg]
    """Concatenate every TextBlock in a Response.content list."""
    parts: list[str] = []
    for block in content:
        if isinstance(block, TextBlock):
            parts.append(block.text)
    return "".join(parts)


def summarize_engagement_to_draft(
    *,
    eng_root: Path,
    vault: Vault,
    llm: LLMClient,
) -> Path | None:
    """Read the engagement vault, ask the LLM to extract candidate Lessons,
    and write the result to <eng_root>/draft-lessons.md.

    Returns the draft path on success, or None if there are no confirmed
    findings to summarize, or the LLM call failed.
    """
    confirmed_findings: list[Finding] = []
    for rel in vault.list_notes("findings"):
        with suppress(Exception):
            f_meta, _ = vault.read_note(rel, Finding)
            if f_meta.status == "confirmed":
                confirmed_findings.append(f_meta)
    if not confirmed_findings:
        return None

    user_input = _build_summarizer_input(vault)
    try:
        response = llm.complete(
            system=_SUMMARIZER_PROMPT,
            messages=[Message(role="user", content=[TextBlock(text=user_input)])],
            tools=[],
        )
    except Exception as exc:
        warnings.warn(
            f"summarize_engagement_to_draft: LLM call failed: {exc}",
            UserWarning, stacklevel=2,
        )
        return None

    text = _extract_text(response.content)
    if not text.strip():
        return None

    draft_path = eng_root / DRAFT_FILENAME
    eng_root.mkdir(parents=True, exist_ok=True)
    draft_path.write_text(text, encoding="utf-8")
    return draft_path
