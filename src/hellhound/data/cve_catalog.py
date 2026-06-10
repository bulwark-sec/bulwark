"""Offline-curated CVE catalog — looked up by component + version.

Each component has a JSON file under ``hellhound/data/cves/<name>.json``
with structure:

    {
      "component": "express",
      "aliases": ["express", "expressjs", "node-express"],
      "summary": "...",
      "cves": [
        {
          "id": "CVE-XXXX-YYYY",
          "severity": "critical|high|moderate|low",
          "summary": "...",
          "affected_at_least": "X.Y.Z",
          "affected_below": "X.Y.Z",
          "fixed_in": "X.Y.Z" or null,
          "poc_pointer": "https://...",       # advisory / GHSA / vendor disclosure
          "exploit_pointer": "50826" | "exploit/multi/http/...",  # optional: searchsploit ID or metasploit module
          "published_at": "2021-12-10"        # optional: ISO date
        },
        ...
      ]
    }

The ``cve_lookup`` agent tool calls into ``lookup(component, version)``
which returns the CVEs whose version range covers ``version``.
``component`` is matched case-insensitively against ``component`` AND
``aliases`` so the agent can pass "Express", "expressjs", or "express.js"
interchangeably.

Version comparison uses ``packaging.version.Version`` — handles standard
semver (major.minor.patch), pre-releases, and post-releases. Unparseable
versions fall back to a string-equality check on ``affected_below``
which is then used as a "version of unknown comparability" signal.
"""
import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

from packaging.version import InvalidVersion, Version


@dataclass(frozen=True)
class CVERecord:
    cve_id: str
    severity: str
    summary: str
    affected_at_least: str | None
    affected_below: str | None
    fixed_in: str | None
    poc_pointer: str | None
    # Optional pointers — let the report engine + cve_lookup surface them
    # when present. `exploit_pointer` is a searchsploit numeric ID (string
    # form, e.g. "50826") or a metasploit module path
    # ("exploit/multi/http/struts2_namespace_ognl"); `published_at` is the
    # advisory publication date in ISO format (YYYY-MM-DD).
    exploit_pointer: str | None = None
    published_at: str | None = None


@dataclass(frozen=True)
class LookupResult:
    component: str           # canonical name (the "component" field, not the alias)
    queried_version: str
    matches: list[CVERecord]  # CVEs whose version range covers queried_version
    version_unknown: bool    # True iff the queried_version couldn't be parsed
    component_known: bool    # True iff the component (or alias) was found


# Built lazily on first access. Not a constant because resources.files() is
# slow enough to want caching.
_INDEX: dict[str, dict[str, Any]] | None = None


def _load_index() -> dict[str, dict[str, Any]]:
    """Discover every JSON file under data/cves/ and build a name index.

    Returns a dict keyed by lowercased canonical name AND by every alias,
    pointing at the raw component dict. Aliases overlap is allowed but
    the last-loaded file wins — components ship distinct alias sets.
    """
    global _INDEX
    if _INDEX is not None:
        return _INDEX

    out: dict[str, dict[str, Any]] = {}
    cves_pkg = resources.files("hellhound.data.cves")
    for entry in cves_pkg.iterdir():
        name = entry.name
        if not name.endswith(".json"):
            continue
        raw = json.loads(entry.read_text(encoding="utf-8"))
        canonical = str(raw["component"]).lower()
        out[canonical] = raw
        for alias in raw.get("aliases", []):
            out[str(alias).lower()] = raw
    _INDEX = out
    return out


def known_components() -> list[str]:
    """Return the canonical names (no aliases) of components in the catalog."""
    seen: set[str] = set()
    for record in _load_index().values():
        seen.add(str(record["component"]))
    return sorted(seen)


def lookup(component: str, version: str) -> LookupResult:
    """Return CVEs for ``component`` whose version range covers ``version``.

    A CVE matches when:
      affected_at_least <= version < affected_below
    Either bound may be missing — interpret as -infinity / +infinity.
    """
    index = _load_index()
    record = index.get(component.lower())
    if record is None:
        return LookupResult(
            component=component,
            queried_version=version,
            matches=[],
            version_unknown=False,
            component_known=False,
        )

    canonical = str(record["component"])
    try:
        target_version = Version(version)
        version_unknown = False
    except InvalidVersion:
        target_version = None
        version_unknown = True

    matches: list[CVERecord] = []
    for raw_cve in record.get("cves", []):
        if version_unknown:
            # Can't compare — surface the CVE record but flag uncertainty.
            matches.append(_to_record(raw_cve))
            continue
        if not _version_in_range(
            target_version,  # type: ignore[arg-type]  # narrowed by version_unknown
            raw_cve.get("affected_at_least"),
            raw_cve.get("affected_below"),
        ):
            continue
        matches.append(_to_record(raw_cve))

    # Severity ordering: critical > high > moderate > low for the report.
    severity_rank = {"critical": 0, "high": 1, "moderate": 2, "low": 3}
    matches.sort(
        key=lambda r: (severity_rank.get(r.severity.lower(), 99), r.cve_id)
    )

    return LookupResult(
        component=canonical,
        queried_version=version,
        matches=matches,
        version_unknown=version_unknown,
        component_known=True,
    )


def _to_record(raw: dict[str, Any]) -> CVERecord:
    return CVERecord(
        cve_id=str(raw["id"]),
        severity=str(raw.get("severity", "unknown")),
        summary=str(raw.get("summary", "")),
        affected_at_least=raw.get("affected_at_least"),
        affected_below=raw.get("affected_below"),
        fixed_in=raw.get("fixed_in"),
        poc_pointer=raw.get("poc_pointer"),
        exploit_pointer=raw.get("exploit_pointer"),
        published_at=raw.get("published_at"),
    )


def _version_in_range(
    target: Version,
    at_least: str | None,
    below: str | None,
) -> bool:
    """Check ``target`` against an [at_least, below) range.

    Either bound may be None / unparseable. An unparseable bound is
    treated as "no constraint" (the comparison is skipped).
    """
    if at_least is not None:
        try:
            if target < Version(at_least):
                return False
        except InvalidVersion:
            pass  # treat unparseable bound as "no lower limit"
    if below is not None:
        try:
            if target >= Version(below):
                return False
        except InvalidVersion:
            pass
    return True
