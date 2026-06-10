"""Per-engagement nuclei template auto-generator.

Walks confirmed Findings in the vault and emits one nuclei YAML
template per eligible finding. The resulting directory plugs straight
into [[nuclei_run]] via its `templates_dir` arg, turning every
confirmed vuln into a regression check that survives the engagement.

Eligibility — a finding produces a template when:
  - `status == 'confirmed'` (we don't seed regressions for guesses),
  - it has at least one `HttpRequestEvidence` with an ABSOLUTE URL
    (nuclei needs to know the base to derive `{{BaseURL}}`),
  - nothing else; the cost of a too-narrow template is the operator
    spotting a false positive at re-test, the cost of a too-wide
    template is the operator missing a regression — we err wide.

The template shape mirrors the standard ProjectDiscovery template
format: top-level `id` / `info` / `requests`, status matcher always
present, optional word matcher when the evidence excerpt is non-empty.
"""
import re
from pathlib import Path
from urllib.parse import urlparse

import yaml

from hellhound.vault import Vault
from hellhound.vault.schema import (
    Finding,
    HttpRequestEvidence,
    parse_note,
)


def _severity_band(cvss: float) -> str:
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss >= 0.1:
        return "low"
    return "info"


def _first_http_evidence(finding: Finding) -> HttpRequestEvidence | None:
    for e in finding.evidence:
        if isinstance(e, HttpRequestEvidence):
            return e
    return None


def _matcher_word_from_excerpt(excerpt: str) -> str | None:
    """Pick a stable, distinctive substring from the excerpt to use as
    a word matcher. Strategy: trim, collapse whitespace, take the first
    80 chars; nuclei matches case-insensitively by default via 'words'.

    Returns None when the excerpt is empty (caller falls back to
    status-only matching).
    """
    s = re.sub(r"\s+", " ", (excerpt or "").strip())
    if not s:
        return None
    # Cap at 80 chars so the matcher isn't fragile to tiny response
    # variations (timestamps, request IDs, etc.).
    return s[:80]


def _path_from_absolute_url(url: str) -> str | None:
    """Strip scheme + host from an absolute URL, return the path+query.

    nuclei templates use `{{BaseURL}}{path}` shape, so we want the
    portion after the host. None when the URL is not absolute (no
    scheme + host)."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return None
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if parsed.fragment:
        path = f"{path}#{parsed.fragment}"
    return path


def generate_nuclei_template(finding: Finding) -> str | None:
    """Return a nuclei YAML template for this finding, or None when
    the finding can't be converted (non-HTTP evidence, relative URL,
    not confirmed)."""
    if finding.status != "confirmed":
        return None
    ev = _first_http_evidence(finding)
    if ev is None:
        return None
    path = _path_from_absolute_url(ev.url)
    if path is None:
        return None

    # Slugify the finding id for the template id field (nuclei convention
    # is lowercase + hyphens). Keep the original F-NNN reference visible.
    slug = re.sub(r"[^a-z0-9]+", "-", finding.title.lower()).strip("-")[:40] or "finding"
    template_id = f"bulwark-{finding.id.lower()}-{slug}"

    matchers: list[dict[str, object]] = []
    if ev.status is not None:
        matchers.append({"type": "status", "status": [ev.status]})
    word = _matcher_word_from_excerpt(ev.excerpt)
    if word is not None:
        matchers.append({
            "type": "word",
            "words": [word],
            "part": "body",
            "case-insensitive": True,
        })

    request: dict[str, object] = {
        "method": (ev.method or "GET").upper(),
        "path": [f"{{{{BaseURL}}}}{path}"],
        "matchers-condition": "and",
        "matchers": matchers,
    }

    classification: dict[str, object] = {}
    if finding.cwe:
        classification["cwe-id"] = [finding.cwe]

    info: dict[str, object] = {
        "name": f"Regression for {finding.id}: {finding.title}",
        "author": "bulwark",
        "severity": _severity_band(finding.cvss),
        "description": (
            f"Auto-generated regression template from confirmed BULWARK "
            f"finding {finding.id}. Re-fires if the original "
            f"detection conditions still hold against the target."
        ),
    }
    if classification:
        info["classification"] = classification

    doc: dict[str, object] = {
        "id": template_id,
        "info": info,
        "requests": [request],
    }
    return yaml.safe_dump(doc, sort_keys=False)


def regenerate_templates_for_vault(vault_dir: Path, out_dir: Path) -> int:
    """Walk vault findings, write one .yaml per eligible finding into
    out_dir. Returns the count written.

    Idempotent — filenames are derived from the finding id so re-running
    overwrites instead of duplicating."""
    vault = Vault(vault_dir)
    rels = vault.list_notes("findings")
    written = 0
    out_dir_was_created = False
    for rel in rels:
        try:
            meta, _body = vault.read_note(rel, Finding)
        except (ValueError, OSError):
            continue
        template = generate_nuclei_template(meta)
        if template is None:
            continue
        if not out_dir_was_created:
            out_dir.mkdir(parents=True, exist_ok=True)
            out_dir_was_created = True
        (out_dir / f"{meta.id}.yaml").write_text(template)
        written += 1
    return written


__all__ = [
    "generate_nuclei_template",
    "parse_note",  # re-export for the rare caller who wants the raw helper
    "regenerate_templates_for_vault",
]
