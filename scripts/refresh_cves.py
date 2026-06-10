#!/usr/bin/env python3
"""Refresh `src/hellhound/data/cves/<component>.json` from the NVD feed.

Usage:
    scripts/refresh_cves.py --component log4j \
        --cpe "cpe:2.3:a:apache:log4j" \
        --top 10

Behaviour:
  - Queries the NIST NVD v2 REST API by CPE prefix.
  - Keeps the top-N CVEs by CVSS score (or 10 by default).
  - Backs up the existing JSON to .json.bak before overwriting.
  - Prints a manifest of which CVE IDs were picked.

The script is invoked manually (or via a cron); it is NOT part of the
test suite. The roadmap for v5.7 plans to wire this into a scheduled
refresh under CI so the catalog never drifts more than 24h behind NVD.

Authentication: NVD allows ~5 unauthenticated requests per 30s. With
an API key (`NVD_API_KEY` env var) the limit lifts to 50 req / 30s.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time
import urllib.parse
import urllib.request
from typing import Any

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TOP_N = 10
USER_AGENT = "bulwark-cve-refresh/0.1 (+https://github.com/bulwark-sec/bulwark)"

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
CVES_DIR = REPO_ROOT / "src" / "hellhound" / "data" / "cves"


def fetch_cves_for(cpe_prefix: str, *, top_n: int = DEFAULT_TOP_N) -> list[dict[str, Any]]:
    """Hit the NVD v2 REST API, return up to ``top_n`` records sorted by
    CVSS v3 base score (highest first).

    Each returned dict matches the on-disk schema: keys are id, severity,
    summary, affected_at_least, affected_below, fixed_in, poc_pointer,
    exploit_pointer, published_at.
    """
    params = {
        "cpeName": cpe_prefix,
        "resultsPerPage": str(min(2000, top_n * 4)),  # over-fetch, we filter
        "noRejected": "",
    }
    url = f"{NVD_URL}?{urllib.parse.urlencode(params)}"
    headers = {"User-Agent": USER_AGENT}
    api_key = os.environ.get("NVD_API_KEY")
    if api_key:
        headers["apiKey"] = api_key

    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        payload = json.loads(resp.read())

    raw_cves = payload.get("vulnerabilities", [])
    parsed: list[dict[str, Any]] = []
    for entry in raw_cves:
        cve = entry.get("cve", {})
        record = _parse_cve(cve)
        if record is not None:
            parsed.append(record)

    # Sort by CVSS score desc, then by ID desc (newer first as a stable tie-break).
    parsed.sort(key=lambda r: (-(r.get("_score") or 0.0), r["id"]), reverse=False)
    parsed.sort(key=lambda r: (-(r.get("_score") or 0.0)))
    for r in parsed:
        r.pop("_score", None)
    return parsed[:top_n]


def _parse_cve(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Extract the fields we care about from one NVD record.

    Returns None when the record lacks the bare minimum (id + description).
    """
    cve_id = cve.get("id")
    if not cve_id:
        return None
    descriptions = cve.get("descriptions") or []
    summary = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        "",
    ).strip()
    if not summary:
        return None

    score, severity = _pick_cvss(cve)
    published_at = cve.get("published", "")[:10] or None  # YYYY-MM-DD

    record: dict[str, Any] = {
        "id": cve_id,
        "severity": severity,
        "summary": summary,
        "affected_at_least": None,
        "affected_below": None,
        "fixed_in": None,
        "poc_pointer": _pick_reference(cve.get("references") or []),
        "exploit_pointer": None,
        "published_at": published_at,
        "_score": score,
    }
    return record


def _pick_cvss(cve: dict[str, Any]) -> tuple[float | None, str]:
    """Return (score, severity) — prefer v3.1, fall back to v3.0, then v2."""
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if not entries:
            continue
        data = entries[0].get("cvssData", {})
        score = data.get("baseScore")
        sev = data.get("baseSeverity") or _severity_from_score(score)
        return (float(score) if score is not None else None, str(sev).lower())
    return (None, "unknown")


def _severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "moderate"
    return "low"


def _pick_reference(refs: list[dict[str, Any]]) -> str | None:
    """Pick the most useful reference URL from the NVD reference list.

    Heuristic: prefer vendor advisories / GHSA links, then anything with
    "Exploit" tag, then the first URL.
    """
    if not refs:
        return None
    # Vendor advisories typically tagged "Vendor Advisory" or "Patch".
    for tag_priority in ("Vendor Advisory", "Patch", "Mitigation", "Exploit"):
        for ref in refs:
            if tag_priority in (ref.get("tags") or []):
                url = ref.get("url")
                if url:
                    return str(url)
    return str(refs[0].get("url", "")) or None


def refresh_component(
    component: str,
    *,
    cpe_prefix: str,
    aliases: list[str] | None = None,
    summary: str = "",
    top_n: int = DEFAULT_TOP_N,
) -> pathlib.Path:
    """Fetch + write `data/cves/<component>.json`. Returns the written path.

    Existing file is backed up to `.json.bak` (single-generation backup
    — re-running overwrites previous backup).
    """
    target = CVES_DIR / f"{component}.json"
    if target.exists():
        backup = target.with_suffix(".json.bak")
        backup.write_bytes(target.read_bytes())
        # Preserve aliases + summary from the existing file when not overridden.
        existing = json.loads(target.read_text())
        aliases = aliases or existing.get("aliases") or [component]
        summary = summary or existing.get("summary") or ""
    if aliases is None:
        aliases = [component]

    cves = fetch_cves_for(cpe_prefix, top_n=top_n)
    payload = {
        "component": component,
        "aliases": aliases,
        "summary": summary or f"Auto-refreshed from NVD ({cpe_prefix}).",
        "cves": cves,
    }
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--component",
        required=True,
        help="Canonical name (matches data/cves/<component>.json)",
    )
    parser.add_argument(
        "--cpe",
        required=True,
        help="CPE 2.3 prefix to query NVD with (e.g. 'cpe:2.3:a:apache:log4j')",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=DEFAULT_TOP_N,
        help=f"Number of top-CVSS CVEs to keep (default: {DEFAULT_TOP_N})",
    )
    parser.add_argument(
        "--alias",
        action="append",
        default=None,
        help="Add an alias (repeatable). If omitted, aliases from the existing file are kept.",
    )
    parser.add_argument(
        "--summary",
        default="",
        help="Component summary. If omitted, the existing summary is kept.",
    )
    args = parser.parse_args()

    print(f"[+] Refreshing {args.component} from NVD ({args.cpe})…")
    try:
        path = refresh_component(
            args.component,
            cpe_prefix=args.cpe,
            aliases=args.alias,
            summary=args.summary,
            top_n=args.top,
        )
    except urllib.error.HTTPError as exc:
        print(f"[!] NVD returned HTTP {exc.code}: {exc.reason}", file=sys.stderr)
        if exc.code == 403:
            print("    Hit NVD rate limit — set NVD_API_KEY for higher quotas.", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[!] failed: {exc}", file=sys.stderr)
        return 1

    written = json.loads(path.read_text())
    cves = written["cves"]
    print(f"[+] wrote {path.relative_to(REPO_ROOT)} — {len(cves)} CVEs")
    print()
    print("Manifest:")
    for c in cves:
        score = c.get("severity", "?").ljust(10)
        date = c.get("published_at") or "????-??-??"
        print(f"  {c['id']:<18}  {score}  {date}")

    # Be polite to the free tier.
    time.sleep(1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
