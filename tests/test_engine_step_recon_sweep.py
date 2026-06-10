"""Unit tests for the recon_sweep orchestrator engine-step (R1)."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.recon_sweep import (
    fingerprint_tech,
    looks_like_domain,
    parse_http_response,
    parse_nmap,
    parse_subfinder,
    split_component_version,
    split_target,
    step_recon_sweep,
    strip_scheme,
)
from hellhound.sandbox import ExecResult

# ---------- pure helpers ----------

def test_strip_scheme_reduces_to_bare_host() -> None:
    assert strip_scheme("https://api.acme.com:8443/login") == "api.acme.com"
    assert strip_scheme("ACME.com") == "acme.com"


def test_split_target_keeps_scheme_and_port() -> None:
    # Surfaced by the Juice Shop run: an app on :3000 must be probed on :3000.
    assert split_target("http://172.18.0.2:3000") == ("http", "172.18.0.2", 3000)
    assert split_target("https://api.acme.com/login") == ("https", "api.acme.com", None)
    assert split_target("acme.com") == ("http", "acme.com", None)


def test_looks_like_domain_rejects_ip() -> None:
    assert looks_like_domain("acme.com") is True
    assert looks_like_domain("10.0.0.5") is False


def test_parse_subfinder_keeps_only_in_scope_subdomains() -> None:
    out = parse_subfinder(
        "acme.com\napi.acme.com\nblog.acme.com\napi.acme.com\nevil.com\n", "acme.com"
    )
    assert out == ["acme.com", "api.acme.com", "blog.acme.com"]  # deduped, evil.com dropped


def test_parse_nmap_extracts_open_services() -> None:
    out = parse_nmap(
        "PORT     STATE SERVICE VERSION\n"
        "22/tcp   open  ssh     OpenSSH 9.0p1\n"
        "80/tcp   open  http    nginx 1.24.0\n"
        "443/tcp  closed https\n"
    )
    assert {s["port"] for s in out} == {22, 80}
    http = next(s for s in out if s["port"] == 80)
    assert http["service"] == "http" and http["banner"] == "nginx 1.24.0"


def test_parse_http_response_splits_status_headers_cookies_body() -> None:
    status, headers, cookies, body = parse_http_response(
        "HTTP/1.1 200 OK\n"
        "Server: nginx/1.24.0\n"
        "Set-Cookie: PHPSESSID=abc; path=/\n"
        "X-Powered-By: PHP/8.1.2\n"
        "\n"
        "<html><body>hi</body></html>"
    )
    assert status == 200
    assert headers["server"] == "nginx/1.24.0"
    assert headers["x-powered-by"] == "PHP/8.1.2"
    assert cookies == ["PHPSESSID=abc; path=/"]
    assert "hi" in body


def test_fingerprint_tech_from_headers_cookies_and_body() -> None:
    tech = fingerprint_tech(
        {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.1.2"},
        ["JSESSIONID=xyz"],
        '<meta name="generator" content="WordPress 6.4"> /wp-content/ data-reactroot',
    )
    assert "nginx/1.24.0" in tech
    assert "PHP/8.1.2" in tech
    assert "Java" in tech            # JSESSIONID cookie
    assert "WordPress 6.4" in tech   # generator meta
    assert "React" in tech           # body marker
    # order-preserving + deduped
    assert len(tech) == len(set(t.lower() for t in tech))


def test_split_component_version() -> None:
    assert split_component_version("nginx/1.24.0") == ("nginx", "1.24.0")
    assert split_component_version("React") == ("React", None)


# ---------- the cascade (mocked ctx) ----------

def _ctx(exec_outputs: dict[str, str], http_body: str) -> tuple[StepContext, MagicMock]:
    sandbox = MagicMock()
    vault = MagicMock()
    scope = MagicMock()
    scope.stealth_profile = "normal"
    ctx = StepContext(
        sandbox=sandbox, vault=vault, scope=scope, audit=MagicMock(),
        args={"target": "acme.com"}, timeout_s=300,
    )

    def fake_exec(cmd: str, **kw: Any) -> ExecResult:
        for marker, out in exec_outputs.items():
            if marker in cmd:
                return ExecResult(stdout=out, stderr="", exit_code=0, truncated=False)
        return ExecResult(stdout="", stderr="", exit_code=0, truncated=False)

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        return ExecResult(stdout=http_body, stderr="", exit_code=0, truncated=False)

    ctx.exec = fake_exec  # type: ignore[method-assign]
    ctx.http = fake_http  # type: ignore[method-assign]
    return ctx, vault


def test_step_writes_hosts_and_services_and_passes() -> None:
    ctx, vault = _ctx(
        exec_outputs={
            "subfinder": "acme.com\napi.acme.com\n",
            "nmap": "80/tcp open http nginx 1.24.0\n22/tcp open ssh OpenSSH 9.0p1\n",
        },
        http_body="HTTP/1.1 200 OK\nServer: nginx/1.24.0\n\n<html>ok</html>",
    )
    result = step_recon_sweep(ctx)

    assert result.passed is True
    paths = [c.kwargs.get("path", "") for c in vault.write_note.call_args_list]
    assert any(p.startswith("hosts/") for p in paths)
    assert any(p.startswith("services/") for p in paths)
    # tech was fingerprinted → next_hint references the stack or known CVEs
    assert result.next_hint is not None
    assert "nginx" in result.next_hint.lower()


def test_step_handles_target_with_no_findings_gracefully() -> None:
    ctx, vault = _ctx(exec_outputs={}, http_body="")
    result = step_recon_sweep(ctx)
    # No subdomains, no services, no tech — still writes the primary host, no crash.
    assert result.passed is False
    assert vault.write_note.called  # the primary host note


def test_step_probes_primary_on_its_port() -> None:
    probed: list[str] = []
    ctx, _vault = _ctx(
        exec_outputs={"nmap": "3000/tcp open http\n"},
        http_body="HTTP/1.1 200 OK\nServer: Express\n\n<html>ok</html>",
    )
    ctx.args = {"target": "http://172.18.0.2:3000"}
    orig = ctx.http

    def capture(method: str, url: str, **kw: Any) -> Any:
        probed.append(url)
        return orig(method, url, **kw)

    ctx.http = capture  # type: ignore[method-assign]
    step_recon_sweep(ctx)
    assert any(":3000/" in u for u in probed), f"expected a :3000 probe, got {probed}"


def test_step_spa_fallback_fingerprints_via_browser(monkeypatch: Any) -> None:
    # Raw HTML carries no markers (SPA shell) but the host is alive → the
    # browser fallback should render it and recover the framework.
    import hellhound.agent.engine_steps.recon_sweep as mod
    monkeypatch.setattr(
        mod, "browser_recon",
        lambda sb, sc, url, **kw: {"tech": ["Angular/17.0.0"], "dom_endpoints": [], "network": []},
    )
    ctx, vault = _ctx(
        exec_outputs={"nmap": "3000/tcp open http\n"},
        http_body="HTTP/1.1 200 OK\n\n<html><body><app-root></app-root></body></html>",
    )
    ctx.args = {"target": "http://10.0.0.5:3000"}
    result = step_recon_sweep(ctx)
    assert "Angular/17.0.0" in (result.next_hint or "")
    # the rendered-DOM tech is written back onto the host note
    bodies = [c.kwargs.get("model") for c in vault.write_note.call_args_list]
    assert any(getattr(m, "tech_stack", None) and "Angular/17.0.0" in m.tech_stack for m in bodies)


def test_step_no_spa_fallback_when_raw_fingerprint_succeeds(monkeypatch: Any) -> None:
    import hellhound.agent.engine_steps.recon_sweep as mod
    called = {"n": 0}

    def spy(*a: Any, **k: Any) -> dict[str, Any]:
        called["n"] += 1
        return {}

    monkeypatch.setattr(mod, "browser_recon", spy)
    ctx, _vault = _ctx(
        exec_outputs={"nmap": "80/tcp open http\n"},
        http_body="HTTP/1.1 200 OK\nServer: nginx/1.24.0\n\nok",
    )
    step_recon_sweep(ctx)
    assert called["n"] == 0  # raw fingerprint found nginx → no browser needed


def test_step_is_registered_as_a_tool() -> None:
    import hellhound.agent.engine_steps as es
    assert "recon_sweep" in es._REGISTRY
