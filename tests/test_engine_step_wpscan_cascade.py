"""Unit tests for the wpscan engine-step.

Wraps the `wpscan` CLI (baked into the Kali sandbox in docker/Dockerfile.kali)
and ingests its JSON into Findings (candidate per component vuln, confirmed for
user enumeration) + a username-only Credential per enumerated user.
"""
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.wpscan_cascade import (
    _build_wpscan_cmd,
    _extract_users,
    _normalize_cve,
    _parse_wpscan,
    _url_host_port,
    step_wpscan,
)
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault

_WPSCAN_JSON = json.dumps({
    "target_url": "http://10.10.10.5/",
    "version": {
        "number": "5.8.1",
        "status": "insecure",
        "vulnerabilities": [
            {
                "title": "WordPress 5.8 - SQLi via WP_Query",
                "references": {"cve": ["2022-21661"]},
                "fixed_in": "5.8.3",
            },
        ],
    },
    "plugins": {
        "contact-form-7": {
            "version": {"number": "5.3.1"},
            "vulnerabilities": [
                {
                    "title": "Contact Form 7 < 5.3.2 - Unrestricted File Upload",
                    "references": {"cve": ["2020-35489"]},
                    "fixed_in": "5.3.2",
                },
            ],
        },
        "akismet": {"version": {"number": "4.1.9"}, "vulnerabilities": []},
    },
    "themes": {"twentytwentyone": {"version": {"number": "1.4"}, "vulnerabilities": []}},
    "users": {"admin": {"id": 1}, "editor": {"id": 2}},
})


def _ctx(tmp_vault: Path, stdout: str, **args: Any) -> StepContext:
    sandbox = MagicMock()
    sandbox.execute = MagicMock(
        return_value=ExecResult(stdout=stdout, stderr="", exit_code=0, truncated=False)
    )
    return StepContext(
        sandbox=sandbox,
        vault=Vault(tmp_vault),
        scope=MagicMock(),
        audit=MagicMock(),
        args=args or {"url": "http://10.10.10.5/"},
    )


# ---------- command building ----------


def test_build_cmd_minimal_quotes_url() -> None:
    cmd = _build_wpscan_cmd(url="http://x/?a=1;b", enumerate_opt="p,t,u", api_token=None)
    assert cmd.startswith("wpscan ")
    assert "--format json" in cmd
    assert "--enumerate" in cmd and "p,t,u" in cmd
    assert "'http://x/?a=1;b'" in cmd  # shlex.quote shape
    assert "--api-token" not in cmd


def test_build_cmd_includes_api_token_when_present() -> None:
    cmd = _build_wpscan_cmd(url="http://x/", enumerate_opt="u", api_token="s3cr3t")
    assert "--api-token" in cmd and "s3cr3t" in cmd


# ---------- parsing ----------


def test_normalize_cve_adds_prefix() -> None:
    assert _normalize_cve(["2020-35489"]) == "CVE-2020-35489"
    assert _normalize_cve(["CVE-2022-21661"]) == "CVE-2022-21661"
    assert _normalize_cve([]) == ""


def test_extract_users_handles_dict_and_list() -> None:
    assert set(_extract_users({"admin": {}, "bob": {}})) == {"admin", "bob"}
    assert _extract_users([{"username": "carol"}, "dave"]) == ["carol", "dave"]
    assert _extract_users(None) == []


def test_url_host_port() -> None:
    assert _url_host_port("http://10.0.0.1/") == ("10.0.0.1", 80)
    assert _url_host_port("https://wp.local:8443/blog") == ("wp.local", 8443)


def test_parse_wpscan_extracts_version_vulns_users() -> None:
    data = _parse_wpscan(_WPSCAN_JSON)
    assert data["version"] == "5.8.1"
    # core SQLi + contact-form-7 upload = 2 vulns (akismet/theme have none)
    assert len(data["vulns"]) == 2
    components = {v["component"] for v in data["vulns"]}
    assert "wordpress" in components
    assert "plugin:contact-form-7" in components
    assert set(data["users"]) == {"admin", "editor"}


def test_parse_wpscan_empty_on_garbage() -> None:
    assert _parse_wpscan("not json at all") == {}
    assert _parse_wpscan("") == {}


# ---------- full step ----------


def test_step_writes_findings_and_creds(tmp_vault: Path) -> None:
    ctx = _ctx(tmp_vault, _WPSCAN_JSON)
    res = step_wpscan(ctx)

    assert res.passed is True
    assert "5.8.1" in res.message
    v = Vault(tmp_vault)
    # 2 vuln findings + 1 user-enumeration finding
    assert len(v.list_notes("findings")) == 3
    # one credential per enumerated user
    assert len(v.list_notes("creds")) == 2
    # the plugin CVE landed in a finding body
    blob = "\n".join(v.cached_read_text(p) for p in v.list_notes("findings"))
    assert "CVE-2020-35489" in blob
    assert "contact-form-7" in blob


def test_step_passes_through_default_enumerate_on_bad_input(tmp_vault: Path) -> None:
    ctx = _ctx(tmp_vault, _WPSCAN_JSON, url="http://10.10.10.5/", enumerate="; rm -rf /")
    step_wpscan(ctx)
    cmd = ctx.sandbox.execute.call_args.args[0]
    assert "p,t,u" in cmd  # malformed enumerate fell back to the safe default


def test_step_uses_api_token_from_env(
    tmp_vault: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("WPSCAN_API_TOKEN", "envtoken")
    ctx = _ctx(tmp_vault, _WPSCAN_JSON)
    step_wpscan(ctx)
    cmd = ctx.sandbox.execute.call_args.args[0]
    assert "--api-token" in cmd and "envtoken" in cmd


def test_step_fails_when_not_wordpress(tmp_vault: Path) -> None:
    ctx = _ctx(tmp_vault, "garbage, not a WP site")
    res = step_wpscan(ctx)
    assert res.passed is False
    assert Vault(tmp_vault).list_notes("findings") == []


def test_step_requires_url(tmp_vault: Path) -> None:
    ctx = _ctx(tmp_vault, _WPSCAN_JSON, foo="bar")
    res = step_wpscan(ctx)
    assert res.passed is False
    assert "url" in res.message.lower()
