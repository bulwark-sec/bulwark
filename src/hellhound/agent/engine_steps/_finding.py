"""Validated Finding construction for engine-steps.

Engine-step cascades build Finding objects in code and write them straight to
the vault via ``ctx.vault.write_note`` — bypassing the ``write_note`` tool
handler's completeness gate. That left the project's evidence-discipline rule
(a ``status='confirmed'`` finding needs reproducible proof) unenforced on the
entire automated path, and some cascades fabricated an ``HttpRequestEvidence``
with a placeholder ``status`` (0 / 200) just to clear the bar.

This module is the single chokepoint that re-imposes the rule:

- ``validate_finding(f)`` runs the SAME ``completeness_errors()`` the handler
  uses and refuses to return an incomplete finding (raising ``EvidenceError``).
  Cascades wrap their ``Finding(...)`` construction in it, so a confirmation
  that cannot prove itself never gets written.
- ``http_status_from(stdout)`` returns the REAL response code from a curl ``-i``
  body, or ``None`` when there is no status line — so cascades stop fabricating
  a code. ``None`` means "no reproducible HTTP evidence captured".
"""
from __future__ import annotations

import re

from hellhound.vault.schema import Finding


class EvidenceError(ValueError):
    """A finding failed the evidence-discipline bar.

    Raised by ``validate_finding`` when ``completeness_errors()`` is non-empty
    (empty evidence, or ``status='confirmed'`` without reproducible proof).
    Engine-step cascades catch this per-method so a weak confirmation degrades
    to "no finding written" rather than a rubber-stamped one.
    """

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


def validate_finding(finding: Finding) -> Finding:
    """Return ``finding`` iff it passes ``completeness_errors()``; else raise.

    Same bar the ``write_note`` handler enforces for human/LLM writes, applied
    to the programmatic engine-step path. A ``status='confirmed'`` finding must
    carry a real ``HttpRequestEvidence`` (status 100-599) or a ``CommandEvidence``
    with non-empty output — a bare observation or a fabricated status will not
    pass.
    """
    errors = finding.completeness_errors()
    if errors:
        raise EvidenceError(errors)
    return finding


_STATUS_RX = re.compile(r"HTTP/[\d.]+\s+(\d{3})\b")


def http_status_from(stdout: str | None) -> int | None:
    """Parse the HTTP status code from a curl ``-i`` response (ExecResult.stdout).

    Returns the first ``HTTP/x.y NNN`` code found, or ``None`` when no status
    line is present. Cascades MUST treat ``None`` as "no reproducible HTTP
    evidence" instead of fabricating a placeholder code.
    """
    if not stdout:
        return None
    m = _STATUS_RX.search(stdout)
    return int(m.group(1)) if m else None
