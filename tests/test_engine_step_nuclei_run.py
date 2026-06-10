"""Unit tests for nuclei_run engine-step.

Wraps the `nuclei` CLI (already baked into the Kali sandbox in
docker/Dockerfile.kali via ProjectDiscovery tooling) and ingests its
JSONL output into Findings. Each nuclei detection → one Finding with
status='confirmed' (nuclei only emits on matched signatures).
"""
import json
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.nuclei_run import (
    _build_nuclei_cmd,
    _parse_jsonl,
    _severity_to_cvss,
    step_nuclei_run,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding


def _make_ctx(stdout: str = "", exit_code: int = 0, **overrides: Any) -> StepContext:
    sandbox = MagicMock()
    sandbox.bridge_ip = "172.18.0.5"
    sandbox.execute = MagicMock(
        return_value=ExecResult(
            stdout=stdout, stderr="", exit_code=exit_code, truncated=False,
        )
    )
    ctx = StepContext(
        sandbox=sandbox,
        vault=overrides.pop("vault", MagicMock()),
        scope=overrides.pop("scope", MagicMock()),
        audit=overrides.pop("audit", MagicMock()),
        args=overrides.pop("args", {"target": "https://target.local/"}),
    )
    return ctx


# Sample nuclei JSONL — what a real run against a vulnerable target looks like.
_SAMPLE_MATCH = {
    "template-id": "tech-detect-nginx-version",
    "info": {
        "name": "nginx version disclosure",
        "severity": "info",
        "classification": {"cwe-id": ["CWE-200"]},
        "tags": ["tech", "nginx"],
    },
    "type": "http",
    "host": "target.local",
    "matched-at": "https://target.local/",
    "extracted-results": ["nginx/1.18.0"],
}

_SAMPLE_HIGH = {
    "template-id": "CVE-2021-44228",
    "info": {
        "name": "Apache Log4j RCE",
        "severity": "critical",
        "classification": {"cwe-id": ["CWE-502"], "cve-id": ["CVE-2021-44228"]},
        "tags": ["cve", "rce", "log4j"],
    },
    "type": "http",
    "host": "target.local",
    "matched-at": "https://target.local/api",
}


# ---------- Argument validation ----------


def test_step_rejects_missing_target() -> None:
    ctx = _make_ctx(args={})
    result = step_nuclei_run(ctx)
    assert not result.passed
    assert "target required" in result.message


def test_step_rejects_invalid_severity_filter() -> None:
    ctx = _make_ctx(args={"target": "https://x/", "severity": "ultra-mega"})
    result = step_nuclei_run(ctx)
    assert not result.passed
    assert "severity" in result.message


# ---------- Command construction ----------


def test_build_cmd_minimal() -> None:
    cmd = _build_nuclei_cmd(target="https://x/", templates_dir=None,
                            severity=None, tags=None)
    assert cmd.startswith("nuclei ")
    assert "-u 'https://x/'" in cmd or '-u "https://x/"' in cmd or "-u https://x/" in cmd
    assert "-jsonl" in cmd
    assert "-no-color" in cmd
    assert "-silent" in cmd


def test_build_cmd_passes_templates_dir() -> None:
    cmd = _build_nuclei_cmd(target="https://x/",
                            templates_dir="/tmp/eng-A/nuclei-templates",
                            severity=None, tags=None)
    assert "-t " in cmd
    assert "nuclei-templates" in cmd


def test_build_cmd_passes_severity_filter() -> None:
    cmd = _build_nuclei_cmd(target="https://x/", templates_dir=None,
                            severity="high,critical", tags=None)
    assert "-severity" in cmd
    assert "high,critical" in cmd


def test_build_cmd_passes_tags_filter() -> None:
    cmd = _build_nuclei_cmd(target="https://x/", templates_dir=None,
                            severity=None, tags="cve,rce")
    assert "-tags" in cmd
    assert "cve,rce" in cmd


def test_build_cmd_quotes_target_safely() -> None:
    """A target like 'https://x/?q=1;rm -rf /' must not break out of
    the shell — shlex.quote wraps in single quotes."""
    target = "https://x/?q=1;rm -rf /"
    cmd = _build_nuclei_cmd(target=target, templates_dir=None,
                            severity=None, tags=None)
    assert "rm -rf" in cmd  # the literal text is preserved
    # but it must be inside single quotes (shlex.quote shape)
    assert "';" not in cmd  # single quote followed by ; would mean escape
    # The path is quoted
    assert f"'{target}'" in cmd


# ---------- JSONL parsing ----------


def test_parse_jsonl_skips_blank_lines() -> None:
    out = "\n".join(["", json.dumps(_SAMPLE_MATCH), "", json.dumps(_SAMPLE_HIGH), ""])
    matches = _parse_jsonl(out)
    assert len(matches) == 2


def test_parse_jsonl_returns_empty_on_no_output() -> None:
    assert _parse_jsonl("") == []


def test_parse_jsonl_drops_lines_that_are_not_dicts() -> None:
    out = '"just a string"\n[1,2,3]\n' + json.dumps(_SAMPLE_MATCH)
    matches = _parse_jsonl(out)
    assert len(matches) == 1
    assert matches[0]["template-id"] == _SAMPLE_MATCH["template-id"]


def test_parse_jsonl_tolerates_corrupted_lines() -> None:
    """One bad line shouldn't kill the rest — nuclei prints warnings
    interleaved sometimes."""
    out = "garbage{not json\n" + json.dumps(_SAMPLE_HIGH) + "\nmore garbage"
    matches = _parse_jsonl(out)
    assert len(matches) == 1


# ---------- Severity mapping ----------


def test_severity_to_cvss_critical() -> None:
    assert _severity_to_cvss("critical") >= 9.0


def test_severity_to_cvss_high() -> None:
    assert 7.0 <= _severity_to_cvss("high") < 9.0


def test_severity_to_cvss_medium() -> None:
    assert 4.0 <= _severity_to_cvss("medium") < 7.0


def test_severity_to_cvss_low() -> None:
    assert 0.1 <= _severity_to_cvss("low") < 4.0


def test_severity_to_cvss_info_is_zero() -> None:
    """nuclei 'info' = pure detection, no security impact."""
    assert _severity_to_cvss("info") == 0.0


def test_severity_to_cvss_unknown_falls_back_to_medium() -> None:
    """Future nuclei versions might add severities — default to medium
    rather than crash so the agent gets a Finding."""
    assert 4.0 <= _severity_to_cvss("apocalyptic") < 7.0


# ---------- Cascade behaviour ----------


def test_step_passes_silently_when_no_matches() -> None:
    ctx = _make_ctx(stdout="", exit_code=0)
    result = step_nuclei_run(ctx)
    assert not result.passed
    assert "no" in result.message.lower() or "0" in result.message
    ctx_vault: MagicMock = ctx.vault  # type: ignore[assignment]
    ctx_vault.write_note.assert_not_called()


def test_step_writes_one_finding_per_match() -> None:
    out = "\n".join([json.dumps(_SAMPLE_MATCH), json.dumps(_SAMPLE_HIGH)])
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    result = step_nuclei_run(ctx)
    assert result.passed
    assert vault_mock.write_note.call_count == 2
    assert result.finding_id == "F-001"


def test_step_finding_includes_template_id_in_title() -> None:
    out = json.dumps(_SAMPLE_HIGH)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    step_nuclei_run(ctx)
    finding: Finding = vault_mock.write_note.call_args.kwargs["model"]
    assert "CVE-2021-44228" in finding.title or "Log4j" in finding.title


def test_step_propagates_cwe_from_classification() -> None:
    out = json.dumps(_SAMPLE_HIGH)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    step_nuclei_run(ctx)
    finding: Finding = vault_mock.write_note.call_args.kwargs["model"]
    assert finding.cwe == "CWE-502"


def test_step_writes_findings_with_status_confirmed() -> None:
    out = json.dumps(_SAMPLE_HIGH)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    step_nuclei_run(ctx)
    finding: Finding = vault_mock.write_note.call_args.kwargs["model"]
    # nuclei only fires on matched signatures — these are confirmed.
    assert finding.status == "confirmed"


def test_step_includes_matched_at_url_in_body() -> None:
    out = json.dumps(_SAMPLE_HIGH)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    step_nuclei_run(ctx)
    body = vault_mock.write_note.call_args.kwargs["body"]
    assert "/api" in body


def test_step_filters_out_info_severity_when_min_severity_set() -> None:
    """Operators don't want their vault polluted with informational
    detections — passing min_severity='low' (default) drops 'info'."""
    out = json.dumps(_SAMPLE_MATCH)  # severity=info
    vault_mock = MagicMock()
    ctx = _make_ctx(
        stdout=out,
        vault=vault_mock,
        args={"target": "https://x/", "min_severity": "low"},
    )
    step_nuclei_run(ctx)
    vault_mock.write_note.assert_not_called()


def test_step_min_severity_default_keeps_info() -> None:
    """No min_severity arg = keep everything nuclei emits (caller may
    want recon-style detections too)."""
    out = json.dumps(_SAMPLE_MATCH)
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(stdout=out, vault=vault_mock)
    step_nuclei_run(ctx)
    vault_mock.write_note.assert_called_once()


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "nuclei_run" in _REGISTRY
    step_def = _REGISTRY["nuclei_run"]
    assert "target" in step_def.input_schema["properties"]
    assert step_def.input_schema["required"] == ["target"]
