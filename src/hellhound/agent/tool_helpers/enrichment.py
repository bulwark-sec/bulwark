"""tool_helpers · enrichment helpers (split out of the 1139-line module)."""
import re
from typing import Any
from urllib.parse import urlparse

from hellhound.vault import Credential, Finding, Vault
from hellhound.vault.schema import TriedNote, parse_note

_ENRICHMENT_TOOLS: frozenset[str] = frozenset({
    "hydra_brute", "login", "http", "recon", "dir_brute", "sqlmap_run", "execute",
})

def inject_vault_context(name: str, args: dict[str, Any], vault: Vault) -> str | None:
    """Return a [VAULT CONTEXT for <tool> target=<X>] block, or None.

    Called from loop._run_steps between dispatch_tool and the feedback
    suffix. Output is prepended to the tool result content with a
    `---\\n` separator. Returns None for tools NOT in _ENRICHMENT_TOOLS
    or when no target can be extracted.
    """
    if name not in _ENRICHMENT_TOOLS:
        return None

    target = _enrichment_target(name, args)
    if target is None:
        return None

    host, port = target  # port may be None
    creds = _enrichment_creds(vault, host, port)
    findings = _enrichment_findings(vault, host, port)
    tried = _enrichment_tried(vault, host)

    target_display = f"{host}:{port}" if port else host
    lines: list[str] = [f"[VAULT CONTEXT for {name} target={target_display}]"]
    lines.append(f"Creds for this host: {len(creds)}")
    for c in creds[:5]:
        secret = c.password or (c.hash[:8] + "…" if c.hash else "")
        lines.append(f"  {c.username}:{secret} on {c.service}:{c.port}")
    lines.append(f"Findings on this host: {len(findings)}")
    for f in findings[:5]:
        cwe = f.cwe or "no-cwe"
        lines.append(f"  {f.id} @ {f.port} — {f.title} ({cwe}, CVSS {f.cvss:.1f}, {f.status})")
    if tried:
        lines.append("Prior tried/failed on this target:")
        for t in tried[:5]:
            lines.append(f"  {t.intent}: {t.attempts} attempt(s), last status={t.status}")
    lines.append("---")
    return "\n".join(lines)

def _enrichment_target(name: str, args: dict[str, Any]) -> tuple[str, int | None] | None:
    """Extract (host, port) the tool acts on. Port may be None."""
    if name in ("hydra_brute", "recon"):
        t = args.get("target")
        if not isinstance(t, str) or not t:
            return None
        return (t, None)
    if name == "login":
        url = str(args.get("url", ""))
        return _parse_url_host_port(url) if url else None
    if name in ("http", "dir_brute", "sqlmap_run"):
        url = str(args.get("url") or args.get("target", ""))
        return _parse_url_host_port(url) if url else None
    if name == "execute":
        cmd = str(args.get("cmd", ""))
        return _extract_host_from_cmd(cmd)
    return None

def _parse_url_host_port(url: str) -> tuple[str, int | None] | None:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    if not parsed.hostname:
        return None
    return (parsed.hostname, parsed.port)

def _extract_host_from_cmd(cmd: str) -> tuple[str, int | None] | None:
    m = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", cmd)
    if m:
        return (m.group(1), None)
    return None

def _enrichment_creds(
    vault: Vault, host: str, port: int | None,
) -> list[Credential]:
    out: list[Credential] = []
    for rel in sorted(vault.list_notes("creds")):
        try:
            c, _ = parse_note(vault._resolve(rel).read_text(), Credential)
        except (ValueError, OSError):
            continue
        if c.host != host:
            continue
        if port is not None and c.port is not None and c.port != port:
            continue
        out.append(c)
    return out

def _enrichment_findings(
    vault: Vault, host: str, port: int | None,
) -> list[Finding]:
    out: list[Finding] = []
    for rel in sorted(vault.list_notes("findings")):
        try:
            f, _ = parse_note(vault._resolve(rel).read_text(), Finding)
        except (ValueError, OSError):
            continue
        if f.host != host:
            continue
        if port is not None and f.port != port:
            continue
        out.append(f)
    out.sort(key=lambda x: -x.cvss)
    return out

def _enrichment_tried(vault: Vault, host: str) -> list[TriedNote]:
    out: list[TriedNote] = []
    for rel in sorted(vault.list_notes("notes/tried")):
        try:
            t, _ = parse_note(vault._resolve(rel).read_text(), TriedNote)
        except (ValueError, OSError):
            continue
        # target may be "host" or "host:port" — match by host prefix
        if t.target == host or t.target.startswith(f"{host}:"):
            out.append(t)
    return out
