"""Tests for the per-engagement nuclei template auto-generator.

Walks confirmed Findings in the vault, generates one nuclei YAML
template per eligible finding (HTTP-evidence ones; command + observation
findings are skipped because nuclei can't replay them). The output dir
is then passed to `nuclei_run` for regression scanning later in the
engagement or on a re-test."""
from pathlib import Path

import yaml

from hellhound.agent.nuclei_templates import (
    generate_nuclei_template,
    regenerate_templates_for_vault,
)
from hellhound.vault.schema import (
    BrowserSessionEvidence,
    CommandEvidence,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
    serialize_note,
)


def _http_finding(
    *,
    fid: str = "F-007",
    title: str = "SQLi on /login",
    host: str = "target.local",
    port: int = 443,
    method: str = "GET",
    url: str = "https://target.local/login?id=1%27+OR+1%3D1--",
    status: int = 500,
    excerpt: str = "You have an error in your SQL syntax",
    cwe: str | None = "CWE-89",
    cvss: float = 8.5,
    status_attr: str = "confirmed",
) -> Finding:
    return Finding(
        id=fid,
        title=title,
        host=host,
        port=port,
        cvss=cvss,
        status=status_attr,  # type: ignore[arg-type]
        cwe=cwe,
        evidence=[
            HttpRequestEvidence(method=method, url=url, status=status, excerpt=excerpt),
        ],
    )


# ---------- Pure generator ----------


def test_generate_template_returns_none_for_command_only_finding() -> None:
    """Commands can't be replayed by nuclei — skip."""
    f = Finding(
        id="F-001", title="nmap scan", host="x", port=22,
        cvss=0.0, status="confirmed",
        evidence=[CommandEvidence(cmd="nmap -p22 x", output_excerpt="open")],
    )
    assert generate_nuclei_template(f) is None


def test_generate_template_returns_none_for_observation_only_finding() -> None:
    f = Finding(
        id="F-002", title="obs", host="x", port=80,
        cvss=0.0, status="confirmed",
        evidence=[ObservationEvidence(text="something I noticed")],
    )
    assert generate_nuclei_template(f) is None


def test_generate_template_returns_none_for_browser_only_finding() -> None:
    """Browser-session evidence can't be replayed by nuclei either —
    nuclei doesn't drive a real browser."""
    f = Finding(
        id="F-003", title="dom xss", host="x", port=443,
        cvss=6.0, status="confirmed",
        evidence=[BrowserSessionEvidence(url="https://x/", cookies={}, console_log=[], network_log=[])],
    )
    assert generate_nuclei_template(f) is None


def test_generate_template_returns_none_for_unconfirmed_finding() -> None:
    """status='candidate' should not seed a regression template — we
    don't know the finding is real yet."""
    f = _http_finding(status_attr="candidate")
    assert generate_nuclei_template(f) is None


def test_generate_template_yields_valid_yaml_for_http_finding() -> None:
    f = _http_finding()
    out = generate_nuclei_template(f)
    assert out is not None
    parsed = yaml.safe_load(out)
    assert isinstance(parsed, dict)


def test_generated_template_id_contains_finding_id() -> None:
    f = _http_finding()
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    # nuclei's id field is the template's stable identifier.
    assert "F-007" in parsed["id"].upper() or "f-007" in parsed["id"]


def test_generated_template_carries_severity_from_cvss() -> None:
    crit = yaml.safe_load(generate_nuclei_template(_http_finding(cvss=9.5)) or "")
    high = yaml.safe_load(generate_nuclei_template(_http_finding(cvss=8.0)) or "")
    med = yaml.safe_load(generate_nuclei_template(_http_finding(cvss=5.0)) or "")
    assert crit["info"]["severity"] == "critical"
    assert high["info"]["severity"] == "high"
    assert med["info"]["severity"] == "medium"


def test_generated_template_carries_cwe_in_classification() -> None:
    f = _http_finding(cwe="CWE-89")
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    cwes = parsed["info"]["classification"]["cwe-id"]
    # nuclei expects a list of strings.
    assert "CWE-89" in cwes


def test_generated_template_request_uses_baseurl_template_var() -> None:
    """Path must reference {{BaseURL}} so the regression run works against
    ANY base — different ports / staging vs prod / re-test target — not
    only the exact URL we captured."""
    f = _http_finding(url="https://target.local/login?id=1")
    out = generate_nuclei_template(f)
    assert out is not None
    assert "{{BaseURL}}" in out
    # And the path component (after the host) is preserved verbatim.
    assert "/login?id=1" in out


def test_generated_template_handles_post_with_body() -> None:
    f = _http_finding(method="POST")
    f = Finding(
        id=f.id, title=f.title, host=f.host, port=f.port, cvss=f.cvss,
        status="confirmed", cwe=f.cwe,
        evidence=[
            HttpRequestEvidence(
                method="POST",
                url="https://target.local/api/login",
                status=200,
                excerpt='{"token":"eyJ"}',
            ),
        ],
    )
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    req = parsed["requests"][0] if "requests" in parsed else parsed["http"][0]
    assert req["method"].upper() == "POST"


def test_generated_template_matcher_uses_excerpt() -> None:
    """The matcher word(s) come from the evidence excerpt — the same
    string that confirmed the bug originally is what we re-check for."""
    f = _http_finding(excerpt="You have an error in your SQL syntax")
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    req = parsed["requests"][0] if "requests" in parsed else parsed["http"][0]
    matchers = req["matchers"]
    word_matchers = [m for m in matchers if m["type"] == "word"]
    assert word_matchers, "expected a word matcher derived from excerpt"
    words = word_matchers[0]["words"]
    assert any("SQL syntax" in w for w in words)


def test_generated_template_matcher_includes_status_code() -> None:
    """A 500-status finding also matches on status — extra constraint
    that drops most false positives at re-test time."""
    f = _http_finding(status=500)
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    req = parsed["requests"][0] if "requests" in parsed else parsed["http"][0]
    matcher_types = [m["type"] for m in req["matchers"]]
    assert "status" in matcher_types


def test_generated_template_falls_back_to_status_only_when_excerpt_empty() -> None:
    """A confirmed HTTP finding with no excerpt still produces a useful
    template — match on status alone is better than no regression test."""
    f = _http_finding(excerpt="")
    parsed = yaml.safe_load(generate_nuclei_template(f) or "")
    req = parsed["requests"][0] if "requests" in parsed else parsed["http"][0]
    # Must still have at least the status matcher.
    matcher_types = [m["type"] for m in req["matchers"]]
    assert "status" in matcher_types


def test_generated_template_skipped_when_url_is_not_absolute() -> None:
    """nuclei needs to know the base — a relative path-only evidence
    URL can't drive a usable template."""
    f = Finding(
        id="F-009", title="bug", host="x", port=80, cvss=5.0,
        status="confirmed",
        evidence=[
            HttpRequestEvidence(method="GET", url="/admin", status=200, excerpt="welcome admin"),
        ],
    )
    assert generate_nuclei_template(f) is None


# ---------- Vault walker ----------


def _seed_finding(vault_dir: Path, f: Finding) -> None:
    (vault_dir / "findings").mkdir(exist_ok=True)
    (vault_dir / "findings" / f"{f.id}.md").write_text(serialize_note(f, "body"))


def test_regenerate_templates_for_vault_writes_one_yaml_per_eligible_finding(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    _seed_finding(tmp_vault, _http_finding(fid="F-001", title="sqli"))
    _seed_finding(tmp_vault, _http_finding(fid="F-002", title="xss",
                                           url="https://x.test/q?v=1",
                                           excerpt="<script>alert"))
    # Skip these — non-HTTP evidence.
    obs = Finding(
        id="F-003", title="obs", host="x", port=80,
        cvss=3.0, status="confirmed",
        evidence=[ObservationEvidence(text="x")],
    )
    _seed_finding(tmp_vault, obs)

    out_dir = tmp_path / "nuclei-templates"
    count = regenerate_templates_for_vault(tmp_vault, out_dir)
    assert count == 2

    files = sorted(out_dir.glob("*.yaml"))
    assert len(files) == 2
    # Each file is parseable YAML with a nuclei-shaped document.
    for f in files:
        doc = yaml.safe_load(f.read_text())
        assert "id" in doc and "info" in doc


def test_regenerate_skips_unconfirmed(tmp_vault: Path, tmp_path: Path) -> None:
    _seed_finding(tmp_vault, _http_finding(fid="F-005", status_attr="candidate"))
    out_dir = tmp_path / "nuclei-templates"
    count = regenerate_templates_for_vault(tmp_vault, out_dir)
    assert count == 0
    assert not out_dir.exists() or not any(out_dir.glob("*.yaml"))


def test_regenerate_returns_zero_on_empty_vault(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    out_dir = tmp_path / "nuclei-templates"
    count = regenerate_templates_for_vault(tmp_vault, out_dir)
    assert count == 0


def test_regenerate_creates_output_dir_if_missing(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    _seed_finding(tmp_vault, _http_finding(fid="F-001"))
    out_dir = tmp_path / "deeply" / "nested" / "out"
    assert not out_dir.exists()
    regenerate_templates_for_vault(tmp_vault, out_dir)
    assert out_dir.exists()


def test_regenerate_overwrites_existing_templates(
    tmp_vault: Path, tmp_path: Path,
) -> None:
    """Idempotent — running it twice produces the same files (not
    duplicates with -1 / -2 suffixes)."""
    _seed_finding(tmp_vault, _http_finding(fid="F-001"))
    out_dir = tmp_path / "templates"
    out_dir.mkdir()
    (out_dir / "F-001.yaml").write_text("stale content")
    count = regenerate_templates_for_vault(tmp_vault, out_dir)
    assert count == 1
    files = list(out_dir.glob("*.yaml"))
    assert len(files) == 1
    assert "stale content" not in files[0].read_text()
