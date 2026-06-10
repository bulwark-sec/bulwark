"""Unit tests for the crawl (katana) engine-step (R2)."""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.crawl import (
    endpoints_from_browser,
    hosts_from_urls,
    in_scope_host,
    interesting_endpoints,
    parse_katana,
    step_crawl,
)
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault

KATANA_OUT = (
    "http://acme.com/\n"
    "http://acme.com/login?next=/admin\n"
    "http://acme.com/api/v1/users\n"
    "http://acme.com/static/app.js\n"
    "http://api.acme.com/graphql\n"
    "http://evil.com/phishing\n"        # out of scope → dropped
    "ftp://acme.com/file\n"             # not http → dropped
    "http://acme.com/api/v1/users\n"    # dup → dropped
)


# ---------- pure helpers ----------

def test_in_scope_host_matches_base_and_subdomains() -> None:
    assert in_scope_host("acme.com", "acme.com") is True
    assert in_scope_host("api.acme.com", "acme.com") is True
    assert in_scope_host("evil.com", "acme.com") is False


def test_parse_katana_filters_and_dedups() -> None:
    urls = parse_katana(KATANA_OUT, "acme.com")
    assert "http://evil.com/phishing" not in urls
    assert "ftp://acme.com/file" not in urls
    assert urls.count("http://acme.com/api/v1/users") == 1
    assert "http://api.acme.com/graphql" in urls  # in-scope subdomain kept


def test_interesting_endpoints_flags_params_and_high_value_paths() -> None:
    urls = parse_katana(KATANA_OUT, "acme.com")
    hot = interesting_endpoints(urls)
    assert "http://acme.com/login?next=/admin" in hot   # query param
    assert "http://acme.com/api/v1/users" in hot         # /api
    assert "http://api.acme.com/graphql" in hot          # /graphql
    assert "http://acme.com/static/app.js" not in hot    # boring


def test_hosts_from_urls_surfaces_new_in_scope_hosts() -> None:
    urls = parse_katana(KATANA_OUT, "acme.com")
    assert hosts_from_urls(urls, "acme.com") == ["api.acme.com"]


# ---------- the cascade (real vault, mocked exec) ----------

def _ctx(tmp_path: Path, katana_stdout: str, *, profile: str = "normal") -> tuple[StepContext, Vault]:
    vroot = tmp_path / "eng" / "vault"
    for s in ("hosts", "services", "findings", "creds", "notes"):
        (vroot / s).mkdir(parents=True, exist_ok=True)
    vault = Vault(vroot)
    scope = MagicMock()
    scope.stealth_profile = profile
    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=scope, audit=MagicMock(),
        args={"target": "acme.com"}, timeout_s=300,
    )

    def fake_exec(cmd: str, **kw: Any) -> ExecResult:
        return ExecResult(stdout=katana_stdout, stderr="", exit_code=0, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]
    return ctx, vault


def test_step_writes_inventory_and_new_hosts(tmp_path: Path) -> None:
    ctx, vault = _ctx(tmp_path, KATANA_OUT)
    result = step_crawl(ctx)

    assert result.passed is True
    # inventory note written
    inv = vault.root / "notes" / "crawl-acme.com.md"
    assert inv.exists()
    assert "/graphql" in inv.read_text()
    # the linked subdomain became a Host note (→ graph)
    assert (vault.root / "hosts" / "api.acme.com.md").exists()
    assert "high-value" in (result.next_hint or "").lower()


def test_step_blocked_under_passive_profile(tmp_path: Path) -> None:
    ctx, _ = _ctx(tmp_path, KATANA_OUT, profile="paranoid")
    result = step_crawl(ctx)
    assert result.passed is False
    assert "passive" in result.message.lower()


def test_step_handles_empty_crawl(tmp_path: Path) -> None:
    ctx, _ = _ctx(tmp_path, "")
    result = step_crawl(ctx)
    assert result.passed is False
    assert "no in-scope endpoints" in result.message.lower()


def test_endpoints_from_browser_filters_scope() -> None:
    rendered = {
        "dom_endpoints": ["http://acme.com/app.js", "http://evil.com/x"],
        "network": ["GET http://acme.com/api/users", "<= 200 http://acme.com/rest/products"],
    }
    eps = endpoints_from_browser(rendered, "acme.com")
    assert "http://acme.com/api/users" in eps      # from the XHR network log
    assert "http://acme.com/rest/products" in eps
    assert all("evil.com" not in e for e in eps)


def test_step_spa_browser_fallback_when_katana_empty(tmp_path: Path, monkeypatch: Any) -> None:
    import hellhound.agent.engine_steps.crawl as cmod
    monkeypatch.setattr(
        cmod, "browser_recon",
        lambda sb, sc, url, **kw: {"dom_endpoints": [], "network": ["GET http://acme.com/api/users"]},
    )
    ctx, vault = _ctx(tmp_path, "")  # katana finds nothing → browser fallback fires
    result = step_crawl(ctx)
    assert result.passed is True
    assert "browser-rendered" in result.message
    assert (vault.root / "notes" / "crawl-acme.com.md").exists()


def test_step_is_registered() -> None:
    import hellhound.agent.engine_steps as es
    assert "crawl" in es._REGISTRY
