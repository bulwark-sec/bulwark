"""tool_helpers · vaultops helpers (split out of the 1139-line module)."""
import difflib
import re
from pathlib import PurePosixPath
from typing import Any

from hellhound.agent.chain_reasoner import CHAIN_TITLE_PREFIX
from hellhound.agent.tool_helpers._common import (
    _KIND_TO_SUBDIR,
    _RECALL_SNIPPET_CHARS,
    _SUMMARY_TOP_FINDINGS,
    _SUMMARY_TOP_HOSTS,
    _normalize_finding_title,
)
from hellhound.vault import Finding, Host, Vault
from hellhound.vault.schema import parse_note


def _build_vault_summary(vault: Vault) -> dict[str, Any]:
    """Walk the vault once and produce a compact dict the LLM can read.

    Cheap alternative to N list_notes + N read_notes: gives the agent a
    single-call view of what's been written, ranked findings, host
    inventory. Designed to be the FIRST tool call of every run so the
    agent doesn't re-derive state from the filesystem.
    """
    counts = {
        kind: len(vault.list_notes(subdir))
        for kind, subdir in _KIND_TO_SUBDIR.items()
    }

    # Top findings by CVSS desc — parsed from frontmatter, skipped on parse error.
    # Uses cached_read_text so repeated vault_summary calls in a long
    # engagement don't re-read every finding file from disk.
    findings: list[dict[str, Any]] = []
    for rel in vault.list_notes("findings"):
        try:
            f_meta, _ = parse_note(vault.cached_read_text(rel), Finding)
        except (ValueError, OSError):
            continue
        findings.append({
            "path": rel,
            "id": f_meta.id,
            "title": f_meta.title,
            "cvss": f_meta.cvss,
            "status": f_meta.status,
            "host": f_meta.host,
            "port": f_meta.port,
        })
    findings.sort(key=lambda f: -f["cvss"])

    # Host inventory — alive flag + tech_stack so the agent knows what's live.
    # Each entry carries an `mtime` sort key (file mod time) so we can rank.
    hosts: list[dict[str, Any]] = []
    for rel in vault.list_notes("hosts"):
        try:
            target = vault._resolve(rel)
            h_meta, _ = parse_note(vault.cached_read_text(rel), Host)
            mtime = target.stat().st_mtime
        except (ValueError, OSError):
            continue
        hosts.append({
            "path": rel,
            "hostname": h_meta.hostname,
            "ip": h_meta.ip,
            "alive": h_meta.alive,
            "tech_stack": h_meta.tech_stack,
            "_mtime": mtime,
        })
    # Rank: alive=True first, then richest tech_stack, then most recent.
    hosts.sort(key=lambda h: (not h["alive"], -len(h["tech_stack"]), -h["_mtime"]))
    capped_hosts = [
        {k: v for k, v in h.items() if k != "_mtime"}
        for h in hosts[:_SUMMARY_TOP_HOSTS]
    ]

    return {
        "counts": counts,
        "total_notes": sum(counts.values()),
        "top_findings": findings[:_SUMMARY_TOP_FINDINGS],
        "hosts": capped_hosts,
    }

def _recall(vault: Vault, query: str, kind: str) -> list[tuple[str, str]]:
    """Search vault notes and return (path, snippet) tuples for matches.

    `kind="any"` searches the whole vault. Otherwise scoped to that
    subdirectory. Substring match is case-insensitive (matches the
    underlying Vault.search semantics) but here we ALSO include a
    contextual snippet around the first hit so the agent doesn't need
    to follow up with read_note.
    """
    if kind == "any":
        candidate_paths = vault.list_notes()
    else:
        subdir = _KIND_TO_SUBDIR.get(kind)
        if subdir is None:
            raise ValueError(f"unknown kind: {kind!r}")
        candidate_paths = vault.list_notes(subdir)

    needle = query.lower()
    hits: list[tuple[str, str]] = []
    for rel in candidate_paths:
        try:
            text = vault.cached_read_text(rel)
        except (OSError, FileNotFoundError):
            continue
        idx = text.lower().find(needle)
        if idx == -1:
            continue
        # Snippet centered on the hit, capped both sides.
        half = _RECALL_SNIPPET_CHARS // 2
        start = max(0, idx - half)
        end = min(len(text), idx + half)
        snippet = text[start:end].strip()
        prefix = "…" if start > 0 else ""
        suffix = "…" if end < len(text) else ""
        hits.append((rel, f"{prefix}{snippet}{suffix}"))
    return hits

def _resolve_note_fuzzy(vault: Vault, requested: str) -> str | None:
    """Resolve a possibly-imprecise note reference to a real relative path.

    Models often pass a bare finding id ('F-001') or a slug without its
    directory ('F-001-ftp-anonymous.md') instead of the full relative path.
    Resolution order: exact path → unique basename/stem-prefix match →
    unique F-id match. Returns None when nothing resolves unambiguously, so
    the caller can offer 'did you mean' suggestions. Path traversal outside
    the vault is never resolved — Vault._resolve stays the security boundary.
    """
    requested = requested.strip()
    if not requested:
        return None
    try:
        if vault._resolve(requested).is_file():
            return requested
    except ValueError:
        return None
    all_notes = vault.list_notes()
    req_stem = PurePosixPath(requested).stem.lower()
    if not req_stem:
        return None
    prefix_hits = [
        rel
        for rel in all_notes
        if (stem := PurePosixPath(rel).stem.lower()) == req_stem
        or stem.startswith(req_stem + "-")
    ]
    if len(prefix_hits) == 1:
        return prefix_hits[0]
    if prefix_hits:
        return None  # ambiguous — let the caller suggest
    m = re.search(r"F-\d{3,}", requested, re.IGNORECASE)
    if m:
        fid = m.group(0).lower()
        id_hits = [
            rel
            for rel in all_notes
            if PurePosixPath(rel).stem.lower().startswith(fid)
        ]
        if len(id_hits) == 1:
            return id_hits[0]
    return None

def _note_name_suggestions(vault: Vault, requested: str, limit: int = 5) -> list[str]:
    """Best-effort 'did you mean' note paths for a miss (substring then fuzzy)."""
    all_notes = vault.list_notes()
    stem = PurePosixPath(requested).stem.lower()
    if stem:
        subs = sorted(
            rel for rel in all_notes if stem in PurePosixPath(rel).name.lower()
        )
        if subs:
            return subs[:limit]
    name = PurePosixPath(requested).name.lower()
    by_name = {PurePosixPath(rel).name.lower(): rel for rel in all_notes}
    close = difflib.get_close_matches(name, list(by_name), n=limit, cutoff=0.4)
    return [by_name[c] for c in close]

def _note_not_found_msg(vault: Vault, requested: str) -> str:
    """Actionable miss message: list nearest notes or point to list_notes."""
    suggestions = _note_name_suggestions(vault, requested)
    if suggestions:
        tail = "did you mean: " + ", ".join(suggestions)
    else:
        tail = "call list_notes to see available notes"
    return (
        f"note '{requested}' not found — {tail}. "
        "Use the full relative path, e.g. findings/F-001-slug.md."
    )


# High-signal secret patterns scanned in execute/http output. Tuned for
# precision — a false nudge wastes a line, a miss loses a finding, so the
# bias is toward silence on benign output. (pattern, category, label).

def _find_duplicate_finding(vault: Vault, new: Finding) -> str | None:
    """Return the rel-path of an existing Finding that matches the new one
    on (host, port, normalized title), or None if it's genuinely new.

    [CHAIN] findings are exempt: a chain combines N other findings, so the
    same title may legitimately reappear under a different parent set.
    Findings with no host or no port are also skipped (we can't dedup
    without a tuple to key on).
    """
    if new.title.startswith(CHAIN_TITLE_PREFIX):
        return None
    if not new.host or new.port is None:
        return None
    new_key = (new.host.lower(), new.port, _normalize_finding_title(new.title))
    for rel in vault.list_notes("findings"):
        try:
            existing, _ = parse_note(vault._resolve(rel).read_text(), Finding)
        except (ValueError, OSError):
            # Corrupt / unreadable note in vault — skip rather than block
            # legitimate writes. Narrowed from bare Exception so an unexpected
            # bug surfaces instead of being swallowed.
            continue
        if existing.title.startswith(CHAIN_TITLE_PREFIX):
            continue
        if not existing.host or existing.port is None:
            continue
        if existing.id == new.id:
            # Same F-ID — that's an update, not a dedup case (let it proceed
            # via normal write, which overwrites idempotently).
            return None
        existing_key = (existing.host.lower(), existing.port, _normalize_finding_title(existing.title))
        if existing_key == new_key:
            return rel
    return None
