"""Layer 3 of v3.10 vault-pulse: capture failed tool attempts as
vault/notes/tried/* notes so the agent doesn't re-try dead-ends.

This module exports two helpers:
- classify_failure: pure function, returns (intent, target) or None
- capture_failure: writes/updates the tried note (added in T3)
"""
import re
from datetime import UTC, datetime
from typing import Any
from urllib.parse import ParseResult, urlparse

from hellhound.vault.schema import TriedNote
from hellhound.vault.store import Vault

# Binaries whose access-denied / permission-denied output is worth capturing.
_FAIL_CAPTURE_BINARIES: tuple[str, ...] = (
    "ldapsearch", "smbclient", "rpcclient", "nxc", "netexec",
    "impacket-", "certipy", "enum4linux", "ldapdomaindump", "windapsearch",
)

# Substrings (case-insensitive) that mark a failed exploit attempt.
_FAIL_MARKERS: tuple[str, ...] = (
    "access denied",
    "permission denied",
    "operation not permitted",
    "unable to connect",
    "no entries",
    "nt_status_access_denied",
    "nt_status_logon_failure",
    "invalid credentials",
    "ldap_bind:",
    # ScopeGuard rejection — captured so the agent stops retrying
    # commands whose target maps to an out-of-scope hostname (observed
    # on HTB Logging 2026-05-11: agent re-tried certipy with the
    # discovered domain 6 times before pivoting).
    "scope violation",
    # ESC8 NTLM relay chain failures from esc8_relay_chain engine-step
    "esc8 chain failed:",
)

# Auth-looking URL path prefixes for http tool failure classification.
_AUTH_PATH_HINTS: tuple[str, ...] = ("/login", "/auth", "/admin", "/signin", "/sso")


def classify_failure(
    *,
    name: str,
    args: dict[str, Any],
    content: str,
    is_error: bool,
) -> tuple[str, str] | None:
    """Return (intent, target) if the result is a captureable failure, else None.

    target is host or host:port (string). intent is a short slug like
    'hydra_smb' or 'ldapsearch_user_enum'. Pure function — no side effects.
    """
    if name == "hydra_brute":
        if "ALL passwords FAILED" in content or _hydra_zero_successful(content):
            service = str(args.get("service", "unknown"))
            target = str(args.get("target", ""))
            if target:
                return (f"hydra_{service}", target)
        return None

    if name == "execute":
        cmd = str(args.get("cmd", ""))
        binary = _first_binary_in_cmd(cmd)
        if binary is None:
            return None
        has_marker = any(m in content.lower() for m in _FAIL_MARKERS)
        if not is_error and not has_marker:
            return None
        verb = _extract_verb(cmd, binary)
        target = _extract_target_from_execute_cmd(cmd)
        if not target:
            return None
        return (f"{binary.rstrip('-')}_{verb}", target)

    if name == "http":
        url = str(args.get("url", ""))
        if not url:
            return None
        parsed = urlparse(url)
        path = parsed.path or "/"
        if not any(hint in path.lower() for hint in _AUTH_PATH_HINTS):
            return None
        head = content[:200].replace("\r", "")
        if (
            " 401 " not in head
            and "401\n" not in head
            and " 403 " not in head
            and "403\n" not in head
        ):
            return None
        host_port = _host_port_from_parsed(parsed)
        slug = path.strip("/").replace("/", "_") or "root"
        return (f"http_auth_{slug}", host_port)

    if name == "sqlmap_run":
        c = content.lower()
        if "do not appear to be injectable" in c or "no parameter found" in c:
            url = str(args.get("url", ""))
            if not url:
                return None
            parsed = urlparse(url)
            host_port = _host_port_from_parsed(parsed)
            if not host_port:
                return None
            slug = (parsed.path or "/").strip("/").replace("/", "_") or "root"
            return (f"sqli_{slug}", host_port)
        return None

    return None


def _hydra_zero_successful(content: str) -> bool:
    return bool(re.search(r"\b0 of \d+ target completed successfully", content))


def _first_binary_in_cmd(cmd: str) -> str | None:
    for b in _FAIL_CAPTURE_BINARIES:
        # Match at start of command, after whitespace, or after a path separator.
        pattern = r"(?:^|[\s/])" + re.escape(b)
        if re.search(pattern, cmd):
            return b
    return None


def _extract_verb(cmd: str, binary: str) -> str:
    """Coarse verb extraction from a known-binary command.

    Heuristic priority: explicit subcommand → meaningful long-flag → 'run'.
    """
    if binary == "ldapsearch":
        if "(objectClass=user)" in cmd or "sAMAccountName" in cmd:
            return "user_enum"
        if "namingContexts" in cmd or "-s base" in cmd:
            return "root_dse"
        return "search"
    if binary == "smbclient":
        if "-L" in cmd:
            return "share_list"
        if re.search(r"-c\s+['\"]?(ls|dir|get)", cmd):
            return "share_access"
        return "connect"
    if binary == "rpcclient":
        match = re.search(r'-c\s+["\']([^"\']+)', cmd)
        if match:
            verb = match.group(1).split()[0]
            return f"rpc_{verb}"
        return "rpc"
    if binary in ("nxc", "netexec"):
        for flag in ("--shares", "--users", "--rid-brute", "--groups"):
            if flag in cmd:
                return flag.lstrip("-").replace("-", "_")
        return "smb"
    if binary == "certipy":
        # Match certipy <subcommand> with subcommand=find
        if re.search(r"\bcertipy\s+find\b", cmd):
            return "find"
        return "run"
    if binary.startswith("impacket-"):
        return "run"
    return "run"


def _extract_target_from_execute_cmd(cmd: str) -> str:
    """Best-effort target extraction: first IPv4 in the command, else SMB / LDAP host."""
    ipv4 = re.search(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", cmd)
    if ipv4:
        return ipv4.group(1)
    smb = re.search(r"//([a-zA-Z0-9.-]+)", cmd)
    if smb:
        return smb.group(1)
    ldap = re.search(r"ldaps?://([a-zA-Z0-9.-]+)", cmd)
    if ldap:
        return ldap.group(1)
    return ""


def _host_port_from_parsed(parsed: ParseResult) -> str:
    host = parsed.hostname or ""
    port = parsed.port
    if port is not None:
        return f"{host}:{port}"
    return host


def capture_failure(
    *,
    name: str,
    args: dict[str, Any],
    content: str,
    is_error: bool,
    vault: Vault,
    step: int,
) -> None:
    """Write or update vault/notes/tried/<intent>_<target>.md if the result
    matches a known failure pattern. Best-effort — any exception is
    swallowed so a vault write error never kills the run.
    """
    classified = classify_failure(
        name=name, args=args, content=content, is_error=is_error
    )
    if classified is None:
        return

    intent, target = classified
    rel = _tried_path(intent, target)
    short_cmd = _short_cmd(name, args)
    short_reason = _short_reason(content)
    now = datetime.now(UTC)

    try:
        if (vault._resolve(rel)).exists():
            existing, body = vault.read_note(rel, TriedNote)
            new_attempts = existing.attempts + 1
            new_body = (
                body.rstrip()
                + f"\nTried at step {step} ({short_cmd}) → {short_reason}."
            )
            vault.update_note(
                rel,
                TriedNote,
                frontmatter_patch={
                    "attempts": new_attempts,
                    "last_attempt": now.isoformat(),
                },
                body=new_body,
            )
        else:
            note = TriedNote(
                target=target,
                intent=intent,
                status="failed",
                last_attempt=now,
                attempts=1,
            )
            body = f"Tried at step {step} ({short_cmd}) → {short_reason}."
            vault.write_note(rel, note, body)
    except Exception:  # best-effort — swallow all errors so vault writes never kill the run
        return


def _tried_path(intent: str, target: str) -> str:
    slug_target = re.sub(r"[^A-Za-z0-9_.-]+", "-", target)
    slug_intent = re.sub(r"[^A-Za-z0-9_]+", "-", intent)
    return f"notes/tried/{slug_intent}_{slug_target}.md"


def _short_cmd(name: str, args: dict[str, Any]) -> str:
    if name == "execute":
        cmd = str(args.get("cmd", ""))
    elif name == "hydra_brute":
        cmd = f"hydra {args.get('service','')}@{args.get('target','')}"
    elif name in ("http", "sqlmap_run", "login"):
        cmd = str(args.get("url", args.get("target", "")))
    else:
        cmd = name
    if len(cmd) > 80:
        cmd = cmd[:77] + "..."
    return cmd


def _short_reason(content: str) -> str:
    snippet = content.strip().splitlines()
    line = snippet[0] if snippet else ""
    if len(line) > 80:
        line = line[:77] + "..."
    return line or "(empty output)"
