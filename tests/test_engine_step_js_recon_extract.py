"""Tests for the js_recon_extract engine-step — JS treasure hunter.

Focuses on the wiring: how HTML + JS bytes flow through the extractors
into Vault writes and a useful StepResult. Pure regex behavior is in
test_js_extract.py.
"""
from collections.abc import Iterable
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.js_recon_extract import (
    step_js_recon_extract,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding


def _http_response(body: str, status: int = 200) -> ExecResult:
    """Build a curl -i shaped response: status line, headers, blank, body."""
    return ExecResult(
        stdout=f"HTTP/1.1 {status} OK\r\nContent-Length: {len(body)}\r\n\r\n{body}",
        stderr="", exit_code=0, truncated=False,
    )


def _ctx(
    *,
    url_to_body: dict[str, ExecResult],
    args: dict[str, Any] | None = None,
    failing_urls: Iterable[str] = (),
    raise_on: dict[str, Exception] | None = None,
) -> StepContext:
    """Build a StepContext whose ctx.http maps URLs to canned ExecResults.

    Anything not in url_to_body returns 404. URLs in failing_urls get
    exit_code=7 (curl: couldn't connect). URLs in raise_on raise the
    given exception (e.g., ScopeViolation)."""
    vault = MagicMock()
    counter = {"n": 0}

    def next_id() -> str:
        counter["n"] += 1
        return f"F-{counter['n']:03d}"

    vault.next_finding_id.side_effect = next_id

    ctx = StepContext(
        sandbox=MagicMock(),
        vault=vault,
        scope=MagicMock(),
        audit=MagicMock(),
        args=args or {"target_url": "https://app.acme.com/dash"},
    )
    raise_map = raise_on or {}

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        if url in raise_map:
            raise raise_map[url]
        if url in failing_urls:
            return ExecResult(stdout="", stderr="curl error", exit_code=7,
                              truncated=False)
        for key, resp in url_to_body.items():
            if url == key:
                return resp
        return ExecResult(stdout="HTTP/1.1 404\r\n\r\n", stderr="",
                          exit_code=0, truncated=False)

    ctx.http = fake_http  # type: ignore[method-assign]
    return ctx


# --- Argument handling --------------------------------------------------


def test_step_fails_fast_without_target_url() -> None:
    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={},
    )
    result = step_js_recon_extract(ctx)
    assert result.passed is False
    assert "target_url" in result.message


def test_step_fails_when_html_fetch_returns_non_zero_exit() -> None:
    ctx = _ctx(
        url_to_body={},
        failing_urls=["https://app.acme.com/dash"],
    )
    result = step_js_recon_extract(ctx)
    assert result.passed is False
    assert "fetch" in result.message.lower()


# --- Happy path ----------------------------------------------------------


def _html_with_scripts() -> str:
    return """
    <html><head>
      <script src="/main.abc.js"></script>
      <script src="/vendor.js"></script>
      <script>const a = "/api/me";</script>
    </head></html>
    """


def _js_with_secret_and_endpoint() -> str:
    return (
        'const KEY = "AKIAIOSFODNN7EXAMPLE";\n'
        'fetch("/api/users");\n'
        'fetch("/api/admin/keys");\n'
    )


def test_step_fetches_each_script_src_from_html() -> None:
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(_html_with_scripts()),
        "https://app.acme.com/main.abc.js": _http_response("console.log(1)"),
        "https://app.acme.com/vendor.js": _http_response("console.log(2)"),
    })
    spy: list[str] = []
    orig = ctx.http

    def tracking_http(method: str, url: str, **kw: Any) -> ExecResult:
        spy.append(url)
        return orig(method, url, **kw)

    ctx.http = tracking_http  # type: ignore[method-assign]
    step_js_recon_extract(ctx)

    assert "https://app.acme.com/dash" in spy
    assert "https://app.acme.com/main.abc.js" in spy
    assert "https://app.acme.com/vendor.js" in spy


def test_step_writes_finding_per_secret_with_cwe_798() -> None:
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(_html_with_scripts()),
        "https://app.acme.com/main.abc.js": _http_response(
            _js_with_secret_and_endpoint()
        ),
        "https://app.acme.com/vendor.js": _http_response("// nothing here"),
    })
    result = step_js_recon_extract(ctx)
    assert result.passed is True
    findings = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "findings/" in c.kwargs.get("path", "")
    ]
    assert findings, "expected at least one finding to be written"
    f_model: Finding = findings[0].kwargs["model"]
    assert f_model.cwe == "CWE-798"
    assert "AKIAIOSFODNN7EXAMPLE" in (f_model.title + findings[0].kwargs["body"])


def test_step_includes_source_script_url_in_finding_body() -> None:
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(_html_with_scripts()),
        "https://app.acme.com/main.abc.js": _http_response(
            _js_with_secret_and_endpoint()
        ),
        "https://app.acme.com/vendor.js": _http_response(""),
    })
    step_js_recon_extract(ctx)
    findings = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "findings/" in c.kwargs.get("path", "")
    ]
    body = findings[0].kwargs["body"]
    # The finding must point to which file the secret lives in.
    assert "main.abc.js" in body


def test_step_writes_endpoint_inventory_note() -> None:
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(_html_with_scripts()),
        "https://app.acme.com/main.abc.js": _http_response(
            _js_with_secret_and_endpoint()
        ),
        "https://app.acme.com/vendor.js": _http_response(""),
    })
    step_js_recon_extract(ctx)
    inventories = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "js-endpoints" in c.kwargs.get("path", "")
    ]
    assert len(inventories) == 1
    body = inventories[0].kwargs["body"]
    for ep in ("/api/users", "/api/admin/keys", "/api/me"):
        assert ep in body


def test_step_does_not_write_inventory_when_no_endpoints_found() -> None:
    """No silly empty inventory note."""
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(
            '<html><head></head><body></body></html>'
        ),
    })
    step_js_recon_extract(ctx)
    inventories = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "js-endpoints" in c.kwargs.get("path", "")
    ]
    assert inventories == []


# --- Resilience ---------------------------------------------------------


def test_step_continues_when_one_script_fetch_fails() -> None:
    """A single 5xx/timeout on one JS bundle must not derail the whole step."""
    ctx = _ctx(
        url_to_body={
            "https://app.acme.com/dash": _http_response(_html_with_scripts()),
            "https://app.acme.com/main.abc.js": _http_response(
                _js_with_secret_and_endpoint()
            ),
        },
        failing_urls=["https://app.acme.com/vendor.js"],
    )
    result = step_js_recon_extract(ctx)
    # secret still found in main.abc.js
    assert result.passed is True


def test_step_continues_when_scope_violation_raised_on_script() -> None:
    """Off-scope CDN script gets skipped, not aborts the step."""
    from hellhound.guards.scope import ScopeViolation

    html = (
        '<html><head>'
        '<script src="/local.js"></script>'
        '<script src="https://cdn.googletagmanager.com/gtag.js"></script>'
        '</head></html>'
    )
    ctx = _ctx(
        url_to_body={
            "https://app.acme.com/dash": _http_response(html),
            "https://app.acme.com/local.js": _http_response(
                'const k = "AKIAIOSFODNN7EXAMPLE";'
            ),
        },
        raise_on={
            "https://cdn.googletagmanager.com/gtag.js":
                ScopeViolation("off-scope"),
        },
    )
    result = step_js_recon_extract(ctx)
    assert result.passed is True
    # The in-scope secret still got written.
    findings = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "findings/" in c.kwargs.get("path", "")
    ]
    assert findings


# --- Limits / config ----------------------------------------------------


def test_step_caps_at_max_scripts() -> None:
    """max_scripts=2 → only fetch the first 2 external scripts."""
    html = "".join(f'<script src="/s{i}.js"></script>' for i in range(5))
    url_map = {"https://app.acme.com/dash": _http_response(html)}
    for i in range(5):
        url_map[f"https://app.acme.com/s{i}.js"] = _http_response(
            f"// script {i}"
        )
    ctx = _ctx(
        url_to_body=url_map,
        args={"target_url": "https://app.acme.com/dash", "max_scripts": 2},
    )
    spy: list[str] = []
    orig = ctx.http

    def tracking_http(method: str, url: str, **kw: Any) -> ExecResult:
        spy.append(url)
        return orig(method, url, **kw)

    ctx.http = tracking_http  # type: ignore[method-assign]
    step_js_recon_extract(ctx)

    js_fetched = [u for u in spy if u.endswith(".js")]
    assert len(js_fetched) == 2


def test_step_respects_inline_scripts_false() -> None:
    """inline_scripts=False → secrets inside <script>...</script> are ignored."""
    html = (
        '<html><head>'
        '<script>const K = "AKIAIOSFODNN7EXAMPLE";</script>'
        '</head></html>'
    )
    ctx = _ctx(
        url_to_body={
            "https://app.acme.com/dash": _http_response(html),
        },
        args={"target_url": "https://app.acme.com/dash",
              "inline_scripts": False},
    )
    step_js_recon_extract(ctx)
    findings = [
        c for c in ctx.vault.write_note.call_args_list  # type: ignore[attr-defined]
        if "findings/" in c.kwargs.get("path", "")
    ]
    assert findings == []


def test_step_summary_message_counts_secrets_and_endpoints() -> None:
    ctx = _ctx(url_to_body={
        "https://app.acme.com/dash": _http_response(_html_with_scripts()),
        "https://app.acme.com/main.abc.js": _http_response(
            _js_with_secret_and_endpoint()
        ),
        "https://app.acme.com/vendor.js": _http_response('fetch("/api/v2/me")'),
    })
    result = step_js_recon_extract(ctx)
    msg = result.message.lower()
    assert "secret" in msg
    assert "endpoint" in msg
