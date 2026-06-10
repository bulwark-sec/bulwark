"""Read-only vault exploration routes.

Lists engagement directories under app.state.engagements_dir, walks the
per-engagement vault/ tree, returns markdown files split into
{frontmatter, body, raw}. Path traversal is rejected by resolving
target paths and checking they stay under the engagement vault root.
"""

import re
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, HTTPException, Request

from hellhound.vault.body import body_lint

router = APIRouter(prefix="/api/vault", tags=["vault"])

# Map a note's top-level vault directory to its body-lint kind. Anything
# else (notes/, stray files) is treated as free-form `raw` → no warnings.
_KIND_BY_DIR = {
    "findings": "finding",
    "hosts": "host",
    "services": "service",
    "creds": "credential",
}


def _kind_from_rel(rel: str) -> str:
    top = rel.replace("\\", "/").split("/", 1)[0]
    return _KIND_BY_DIR.get(top, "raw")

# Findings are written as F-NNN where NNN is at least 3 digits — see
# Vault.write_finding(). Chain bodies say "combines findings: F-001,
# F-002." so a simple word-boundary regex catches every parent id.
_FINDING_ID_RE = re.compile(r"\bF-\d{3,}\b")
_CHAIN_TITLE_PREFIX = "[CHAIN]"


@router.get("/engagements")
def list_engagements(request: Request) -> dict[str, list[dict[str, Any]]]:
    base: Path = request.app.state.engagements_dir
    if not base.exists():
        return {"engagements": []}
    entries: list[dict[str, Any]] = []
    for child in sorted(base.iterdir()):
        if child.is_dir() and (child / "vault").is_dir():
            entries.append(
                {
                    "name": child.name,
                    "modified_at": child.stat().st_mtime,
                }
            )
    return {"engagements": entries}


@router.get("/engagements/{name}/tree")
def list_tree(name: str, request: Request) -> dict[str, Any]:
    vault = _resolve_vault(name, request)
    files: list[dict[str, Any]] = []
    for path in sorted(vault.rglob("*.md")):
        files.append(
            {
                "rel": str(path.relative_to(vault)),
                "size": path.stat().st_size,
                "modified_at": path.stat().st_mtime,
            }
        )
    return {"name": name, "entries": files}


@router.get("/engagements/{name}/findings-summary")
def findings_summary(name: str, request: Request) -> dict[str, list[dict[str, Any]]]:
    """Lightweight metadata for every finding file under ``findings/``.

    One round-trip lets the Board page render:
      - severity / status badges on each card
      - automatic chain edges (the chain reasoner stores parent ids in
        the body text — we extract them server-side so the client
        doesn't pay N+1 round-trips fetching individual files)

    Returns ``{findings: [{rel, id, title, cvss, status, is_chain,
    parent_findings}]}``.
    """
    vault = _resolve_vault(name, request)
    findings_dir = vault / "findings"
    if not findings_dir.is_dir():
        return {"findings": []}

    out: list[dict[str, Any]] = []
    for path in sorted(findings_dir.rglob("*.md")):
        try:
            text = path.read_text()
        except OSError:
            continue
        frontmatter, body = _split_frontmatter(text)
        title = str(frontmatter.get("title") or path.stem)
        is_chain = title.startswith(_CHAIN_TITLE_PREFIX)
        # Extract parent IDs for chain findings. The chain reasoner
        # stores them in two places — the body ("combines findings:
        # F-001, F-002.") and the ObservationEvidence text ("Chain
        # combines findings F-001, F-002: ..."). We scan both because
        # older or demo-seeded findings sometimes carry the IDs only
        # in evidence (compact body), and vice-versa.
        parents: list[str] = []
        if is_chain:
            self_id = str(frontmatter.get("id") or path.stem)
            haystack = body
            evidence = frontmatter.get("evidence")
            if isinstance(evidence, list):
                for ev in evidence:
                    if isinstance(ev, dict):
                        ev_text = ev.get("text")
                        if isinstance(ev_text, str):
                            haystack += "\n" + ev_text
            seen: set[str] = set()
            for match in _FINDING_ID_RE.findall(haystack):
                if match == self_id or match in seen:
                    continue
                seen.add(match)
                parents.append(match)
        body_warnings = body_lint("finding", body)
        out.append({
            "rel": str(path.relative_to(vault)),
            "id": frontmatter.get("id") or path.stem,
            "title": title,
            "cvss": frontmatter.get("cvss"),
            "status": frontmatter.get("status"),
            "is_chain": is_chain,
            "parent_findings": parents,
            "body_complete": not body_warnings,
            "body_warnings": body_warnings,
        })
    return {"findings": out}


@router.get("/engagements/{name}/file")
def read_file(name: str, rel: str, request: Request) -> dict[str, Any]:
    vault = _resolve_vault(name, request)
    target = (vault / rel).resolve()
    if not target.is_relative_to(vault.resolve()):
        raise HTTPException(status_code=400, detail="path escapes vault")
    if not target.is_file():
        raise HTTPException(status_code=404, detail="file not found")
    text = target.read_text()
    frontmatter, body = _split_frontmatter(text)
    body_warnings = body_lint(_kind_from_rel(rel), body)
    return {
        "rel": rel,
        "frontmatter": frontmatter,
        "body": body,
        "raw": text,
        "body_warnings": body_warnings,
        "body_complete": not body_warnings,
    }


def _resolve_vault(name: str, request: Request) -> Path:
    base: Path = request.app.state.engagements_dir
    if "/" in name or ".." in name or name.startswith("."):
        raise HTTPException(status_code=400, detail="bad engagement name")
    candidate = (base / name).resolve()
    if not candidate.is_relative_to(base.resolve()):
        raise HTTPException(status_code=400, detail="bad engagement name")
    vault = candidate / "vault"
    if not vault.is_dir():
        raise HTTPException(status_code=404, detail="vault not found")
    return vault


def _split_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    if not text.startswith("---\n"):
        return {}, text
    parts = text.split("---\n", 2)
    if len(parts) < 3:
        return {}, text
    _, raw, body = parts
    try:
        loaded = yaml.safe_load(raw)
    except yaml.YAMLError:
        return {}, text
    if not isinstance(loaded, dict):
        return {}, text
    return loaded, body
