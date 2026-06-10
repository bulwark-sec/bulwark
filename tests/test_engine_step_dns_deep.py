"""Unit tests for the dns_deep engine-step (R4)."""
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import hellhound.agent.engine_steps.dns_deep as dns_deep_mod
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.dns_deep import (
    axfr_succeeded,
    parse_axfr,
    parse_crtsh,
    parse_ns,
    permutations,
    resolves,
    step_dns_deep,
)
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault

AXFR_DUMP = (
    "acme.com.        300 IN SOA ns1.acme.com. admin.acme.com. 1 7200 3600 1209600 3600\n"
    "acme.com.        300 IN NS  ns1.acme.com.\n"
    "internal.acme.com. 300 IN A 10.0.0.5\n"
    "vpn.acme.com.    300 IN A 10.0.0.9\n"
    "*.acme.com.      300 IN A 1.2.3.4\n"
)
CRTSH = json.dumps([
    {"name_value": "api.acme.com\n*.acme.com"},
    {"name_value": "blog.acme.com"},
    {"name_value": "evil.com"},
])


# ---------- pure helpers ----------

def test_parse_ns() -> None:
    assert parse_ns("ns1.acme.com.\nns2.acme.com.\n", "acme.com") == ["ns1.acme.com", "ns2.acme.com"]


def test_parse_axfr_extracts_in_scope_names_skips_wildcard() -> None:
    names = parse_axfr(AXFR_DUMP, "acme.com")
    assert "internal.acme.com" in names
    assert "vpn.acme.com" in names
    assert all(not n.startswith("*") for n in names)


def test_axfr_succeeded_detects_zone_vs_failure() -> None:
    assert axfr_succeeded(AXFR_DUMP) is True
    assert axfr_succeeded("; Transfer failed.") is False
    assert axfr_succeeded("") is False


def test_parse_crtsh_filters_scope_and_wildcards() -> None:
    hosts = parse_crtsh(CRTSH, "acme.com")
    assert "api.acme.com" in hosts
    assert "blog.acme.com" in hosts
    assert "acme.com" in hosts          # from *.acme.com → apex
    assert "evil.com" not in hosts


def test_permutations_and_resolves() -> None:
    perms = permutations("acme.com", ["dev", "admin"])
    assert perms == ["dev.acme.com", "admin.acme.com"]
    assert resolves("10.0.0.5\n") is True
    assert resolves("") is False


# ---------- the cascade (real vault, mocked exec + crt.sh) ----------

def _ctx(
    tmp_path: Path, *, ns: str, axfr: str, resolved: set[str], profile: str = "normal",
) -> tuple[StepContext, Vault]:
    vroot = tmp_path / "eng" / "vault"
    for s in ("hosts", "services", "findings", "creds", "notes"):
        (vroot / s).mkdir(parents=True, exist_ok=True)
    vault = Vault(vroot)
    scope = MagicMock()
    scope.stealth_profile = profile
    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=scope, audit=MagicMock(),
        args={"target": "acme.com"}, timeout_s=240,
    )

    def fake_exec(cmd: str, **kw: Any) -> ExecResult:
        if "NS acme.com" in cmd:
            return ExecResult(stdout=ns, stderr="", exit_code=0, truncated=False)
        if cmd.startswith("dig AXFR"):
            return ExecResult(stdout=axfr, stderr="", exit_code=0, truncated=False)
        if cmd.startswith("dig +short A "):
            if any(cmd.endswith(r) for r in resolved):
                return ExecResult(stdout="10.1.2.3\n", stderr="", exit_code=0, truncated=False)
            return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)
        return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]
    return ctx, vault


def test_step_axfr_writes_finding_and_hosts(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(dns_deep_mod, "fetch_crtsh", lambda d, **k: CRTSH)
    ctx, vault = _ctx(tmp_path, ns="ns1.acme.com.\n", axfr=AXFR_DUMP, resolved=set())
    result = step_dns_deep(ctx)

    assert result.passed is True
    assert result.finding_id is not None
    assert (vault.root / "hosts" / "internal.acme.com.md").exists()      # from AXFR
    assert (vault.root / "hosts" / "api.acme.com.md").exists()           # from crt.sh
    assert list((vault.root / "findings").glob("*zone-transfer*.md"))
    assert "zone transfer" in (result.next_hint or "").lower()


def test_step_passive_profile_skips_active_but_uses_crtsh(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(dns_deep_mod, "fetch_crtsh", lambda d, **k: CRTSH)
    ctx, vault = _ctx(tmp_path, ns="ns1.acme.com.\n", axfr=AXFR_DUMP, resolved=set(), profile="paranoid")
    result = step_dns_deep(ctx)
    # crt.sh hosts still discovered, but no AXFR finding (active skipped)
    assert result.passed is True
    assert result.finding_id is None
    assert (vault.root / "hosts" / "blog.acme.com.md").exists()


def test_step_permutation_brute_finds_resolving_host(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(dns_deep_mod, "fetch_crtsh", lambda d, **k: "[]")
    ctx, vault = _ctx(tmp_path, ns="", axfr="; Transfer failed.", resolved={"admin.acme.com"})
    result = step_dns_deep(ctx)
    assert result.passed is True
    assert (vault.root / "hosts" / "admin.acme.com.md").exists()


def test_step_rejects_non_domain(tmp_path: Path) -> None:
    ctx, _ = _ctx(tmp_path, ns="", axfr="", resolved=set())
    ctx.args = {"target": "10.0.0.5"}
    result = step_dns_deep(ctx)
    assert result.passed is False


def test_step_is_registered() -> None:
    import hellhound.agent.engine_steps as es
    assert "dns_deep" in es._REGISTRY
