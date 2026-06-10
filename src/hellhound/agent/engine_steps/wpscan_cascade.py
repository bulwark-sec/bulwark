"""wpscan_cascade — wrap the `wpscan` CLI as an engine-step.

WordPress is the most-exploited CMS in the wild and most real compromises live
in PLUGINS/THEMES, not core. The generic web cascades (nuclei, dir_brute, sqli,
lfi…) catch some of that, but BULWARK had no dedicated WordPress enumerator —
this closes the gap. The step:

  - builds a `wpscan --url <url> --no-banner --format json --enumerate <p,t,u>
    [--api-token <token>]` command (the WPSCAN_API_TOKEN env var, when set,
    unlocks the vuln-DB lookups; without it wpscan still enumerates the WP
    version, installed plugins/themes, and valid usernames),
  - executes it in the sandbox (scope-checked + audited via ctx.exec),
  - parses the JSON: WP version + per-component vulnerabilities + users,
  - writes one Finding (status='candidate' — version-implied, validate with a
    PoC) per plugin/theme/core vuln, one 'confirmed' Finding for username
    enumeration exposure, and one username-only Credential per enumerated user
    so the credential-spray flow has targets.

Pairs with `exploit_search` (component='wordpress' + the detected version) for
the curated core CVE catalog, and with `default_creds_cascade` / hydra for the
enumerated users.
"""
from __future__ import annotations

import json
import os
import re
import shlex
from typing import Any

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import (
    CommandEvidence,
    Credential,
    Evidence,
    Finding,
    ObservationEvidence,
)

# Default enumeration: plugins, themes, users (passive — broad inventory).
_DEFAULT_ENUMERATE = "p,t,u"
# wpscan --enumerate codes are short lowercase tokens (p, t, u, vp, ap, vt, ...).
_ENUMERATE_RX = re.compile(r"[a-z]{1,3}(?:,[a-z]{1,3})*")


def _build_wpscan_cmd(*, url: str, enumerate_opt: str, api_token: str | None) -> str:
    """Compose the wpscan command. Every user-controlled value is shlex.quoted
    so a crafted URL / token can't smuggle shell."""
    parts = [
        "wpscan",
        "--url", shlex.quote(url),
        "--no-banner",
        "--format", "json",
        "--random-user-agent",
        "--disable-tls-checks",
    ]
    if enumerate_opt:
        parts.extend(["--enumerate", shlex.quote(enumerate_opt)])
    if api_token:
        parts.extend(["--api-token", shlex.quote(api_token)])
    return " ".join(parts)


def _loads_loose(stdout: str | None) -> dict[str, Any]:
    """Parse the single JSON object wpscan emits, tolerating leading/trailing
    noise (warnings before the JSON). Returns {} on any failure."""
    if not stdout:
        return {}
    start = stdout.find("{")
    end = stdout.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return {}
    try:
        obj = json.loads(stdout[start : end + 1])
    except (ValueError, TypeError):
        return {}
    return obj if isinstance(obj, dict) else {}


def _normalize_cve(raw: Any) -> str:
    """wpscan lists CVEs as bare ids ('2020-35489') — normalize to CVE-XXXX-YYYY."""
    if not isinstance(raw, list) or not raw:
        return ""
    c = str(raw[0]).strip()
    return c if c.upper().startswith("CVE-") else f"CVE-{c}"


def _collect_vulns(
    out: list[dict[str, str]], *, component: str, version: str, raw: Any
) -> None:
    if not isinstance(raw, list):
        return
    for v in raw:
        if not isinstance(v, dict):
            continue
        refs = v.get("references") or {}
        cve = _normalize_cve(refs.get("cve")) if isinstance(refs, dict) else ""
        out.append({
            "component": component,
            "version": version,
            "title": str(v.get("title") or "untitled vulnerability"),
            "cve": cve,
            "fixed_in": str(v.get("fixed_in") or ""),
        })


def _component_version(obj: Any) -> str:
    """Pull a component's version number from wpscan's nested shape."""
    if isinstance(obj, dict):
        ver = obj.get("version")
        if isinstance(ver, dict):
            return str(ver.get("number") or "")
    return ""


def _extract_users(raw: Any) -> list[str]:
    if isinstance(raw, dict):
        return [str(k) for k in raw]
    if isinstance(raw, list):
        out: list[str] = []
        for u in raw:
            if isinstance(u, str):
                out.append(u)
            elif isinstance(u, dict):
                name = u.get("username") or u.get("login") or u.get("name")
                if name:
                    out.append(str(name))
        return out
    return []


def _parse_wpscan(stdout: str | None) -> dict[str, Any]:
    """Extract {version, vulns[], users[]} from wpscan JSON. Empty dict if the
    output isn't parseable / WordPress wasn't detected."""
    obj = _loads_loose(stdout)
    if not obj:
        return {}
    version_obj = obj.get("version") or {}
    version = str(version_obj.get("number") or "") if isinstance(version_obj, dict) else ""
    vulns: list[dict[str, str]] = []
    _collect_vulns(
        vulns, component="wordpress", version=version,
        raw=(obj.get("version") or {}).get("vulnerabilities"),
    )
    for kind, prefix in (("plugins", "plugin"), ("themes", "theme")):
        group = obj.get(kind) or {}
        if not isinstance(group, dict):
            continue
        for name, comp in group.items():
            _collect_vulns(
                vulns,
                component=f"{prefix}:{name}",
                version=_component_version(comp),
                raw=comp.get("vulnerabilities") if isinstance(comp, dict) else None,
            )
    users = _extract_users(obj.get("users"))
    return {"version": version, "vulns": vulns, "users": users}


def _url_host_port(url: str) -> tuple[str, int]:
    m = re.match(r"https?://([^:/]+)(?::(\d+))?", url)
    if not m:
        return url or "unknown", 80
    host = m.group(1)
    if m.group(2):
        return host, int(m.group(2))
    return host, 443 if url.startswith("https://") else 80


def _slug(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-") or "x"


def _vuln_finding(
    v: dict[str, str], *, finding_id: str, host: str, port: int, cmd: str
) -> tuple[Finding, str]:
    label = f"{v['component']} {v['version']}".strip()
    cve = v["cve"]
    cvss = 7.5 if cve else 5.3
    evidence: list[Evidence] = [
        ObservationEvidence(
            text=f"wpscan: {label} affected by '{v['title']}'"
            + (f" ({cve})" if cve else ""),
        ),
        CommandEvidence(cmd=cmd, output_excerpt=json.dumps(v, sort_keys=True)[:200]),
    ]
    finding = validate_finding(Finding(
        id=finding_id,
        title=f"[wpscan] {label} — {v['title']}"[:200],
        host=host,
        port=port,
        cvss=cvss,
        cwe=None,
        status="candidate",
        evidence=evidence,
    ))
    body = (
        f"# {finding.title}\n\n"
        f"wpscan matched **{label}** against its vulnerability database — "
        f"version-implied, so validate with a working PoC before reporting as "
        f"confirmed.\n\n"
        f"- CVE: {cve or '(none listed)'}\n"
        f"- Fixed in: {v['fixed_in'] or '(unknown)'}\n"
    )
    return finding, body


def _user_enum_finding(
    users: list[str], *, finding_id: str, host: str, port: int, cmd: str, version: str
) -> tuple[Finding, str]:
    evidence: list[Evidence] = [
        ObservationEvidence(
            text=f"wpscan enumerated {len(users)} WordPress user(s): "
            + ", ".join(users[:10]),
        ),
        CommandEvidence(cmd=cmd, output_excerpt=("users: " + ", ".join(users))[:200]),
    ]
    finding = validate_finding(Finding(
        id=finding_id,
        title="[wpscan] WordPress username enumeration",
        host=host,
        port=port,
        cvss=5.3,
        cwe="CWE-200",
        status="confirmed",
        evidence=evidence,
    ))
    body = (
        f"# {finding.title}\n\n"
        f"wpscan enumerated valid WordPress usernames (WP "
        f"{version or 'unknown'}) — feed these to password spraying.\n\n"
        "## Users\n" + "\n".join(f"- {u}" for u in users) + "\n"
    )
    return finding, body


@register_step(
    name="wpscan",
    description=(
        "Enumerate a WordPress site with wpscan: detect the WP version, "
        "installed plugins/themes (+ known vulns), and valid usernames. "
        "Args: url (required, e.g. http://host/). Optional: enumerate "
        "(wpscan --enumerate codes, default 'p,t,u'). Set the WPSCAN_API_TOKEN "
        "env var to unlock vulnerability-database lookups. Writes a candidate "
        "Finding per component vuln, a confirmed Finding for user enumeration, "
        "and a username-only Credential per user for spraying."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "url": {"type": "string", "description": "WordPress base URL, e.g. http://10.10.10.5/"},
            "enumerate": {
                "type": "string",
                "description": "wpscan --enumerate codes (default 'p,t,u' = plugins, themes, users).",
            },
        },
        "required": ["url"],
    },
    default_timeout_s=900,
)
def step_wpscan(ctx: StepContext) -> StepResult:
    url = str(ctx.args.get("url", "")).strip()
    if not url:
        return StepResult(passed=False, message="url required")

    enumerate_opt = ctx.args.get("enumerate")
    if not isinstance(enumerate_opt, str) or not _ENUMERATE_RX.fullmatch(enumerate_opt):
        enumerate_opt = _DEFAULT_ENUMERATE

    api_token = os.environ.get("WPSCAN_API_TOKEN") or None
    cmd = _build_wpscan_cmd(url=url, enumerate_opt=enumerate_opt, api_token=api_token)
    result = ctx.exec(cmd, timeout=ctx.timeout_s)

    data = _parse_wpscan(result.stdout)
    if not data:
        return StepResult(
            passed=False,
            message=f"wpscan: no parseable output for {url} (WordPress not detected?)",
        )

    version = str(data["version"])
    vulns: list[dict[str, str]] = data["vulns"]
    users: list[str] = data["users"]
    host, port = _url_host_port(url)

    written: list[str] = []
    first_evidence: list[Evidence] = []
    skipped = 0

    for v in vulns:
        fid = ctx.vault.next_finding_id()
        try:
            finding, body = _vuln_finding(v, finding_id=fid, host=host, port=port, cmd=cmd)
        except EvidenceError:
            skipped += 1
            continue
        ctx.vault.write_note(
            path=f"findings/{fid}-wpscan-{_slug(v['component'])[:50]}.md",
            model=finding,
            body=body,
        )
        if not first_evidence:
            first_evidence = list(finding.evidence)
        written.append(fid)

    if users:
        fid = ctx.vault.next_finding_id()
        try:
            finding, body = _user_enum_finding(
                users, finding_id=fid, host=host, port=port, cmd=cmd, version=version
            )
            ctx.vault.write_note(
                path=f"findings/{fid}-wpscan-user-enum.md", model=finding, body=body
            )
            if not first_evidence:
                first_evidence = list(finding.evidence)
            written.append(fid)
        except EvidenceError:
            skipped += 1

    cred_count = 0
    for u in users:
        ctx.vault.write_note(
            path=f"creds/wpscan-{_slug(u)[:50]}.md",
            model=Credential(
                host=host, service="http", port=port, username=u, source="other"
            ),
            body=(
                f"# WordPress user `{u}`\n\n"
                f"Enumerated by wpscan on {host}:{port}. Password unknown — "
                f"spray target (try default_creds / hydra against wp-login.php).\n"
            ),
        )
        cred_count += 1

    passed = bool(version or vulns or users)
    message = (
        f"wpscan {url}: WordPress {version or '?'} — {len(vulns)} vuln(s), "
        f"{len(users)} user(s); wrote {len(written)} finding(s), "
        f"{cred_count} cred candidate(s)"
    )
    if skipped:
        message += f" ({skipped} unprovable, dropped)"
    return StepResult(
        passed=passed,
        evidence=first_evidence,
        finding_id=written[0] if written else None,
        message=message,
        next_hint=(
            "spray the enumerated users against wp-login.php (default_creds / "
            f"hydra); run exploit_search component='wordpress' version='{version}' "
            "for curated core CVEs; validate each candidate plugin/theme vuln "
            "with a PoC before reporting it confirmed."
        ),
    )
