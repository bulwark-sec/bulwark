"""Tests for the waf_bypass_cascade engine-step.

Verifies the orchestration: WAF detection on initial probe, cascade
iteration, lessons-store memoization (recall + write), graceful
short-circuits.
"""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.waf_bypass_cascade import (
    step_waf_bypass_cascade,
)
from hellhound.lessons.waf_store import WafBypass, load_waf_bypasses, write_waf_bypass
from hellhound.sandbox import ExecResult

# --- Test helpers ------------------------------------------------------


def _http(status: int, *, headers: dict[str, str] | None = None,
          body: str = "") -> ExecResult:
    """Build a curl -i shaped response."""
    headers = headers or {}
    header_lines = "\r\n".join(f"{k}: {v}" for k, v in headers.items())
    return ExecResult(
        stdout=f"HTTP/1.1 {status} OK\r\n{header_lines}\r\n\r\n{body}",
        stderr="", exit_code=0, truncated=False,
    )


def _ctx(
    *,
    response_by_payload: dict[str, ExecResult],
    args: dict[str, Any] | None = None,
    vault_root: Path | None = None,
) -> tuple[StepContext, MagicMock]:
    """Returns (ctx, http_spy). http_spy records every (method, url) call."""
    vault = MagicMock()
    if vault_root is not None:
        vault.root = vault_root
    else:
        vault.root = MagicMock()

    http_spy = MagicMock()

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        http_spy(method, url)
        # Match the payload by looking for any registered fragment in the URL
        for fragment, resp in response_by_payload.items():
            if fragment in url:
                return resp
        # Default: 200 OK so unknown payloads register as "accepted"
        return _http(200, body="<html>ok</html>")

    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=MagicMock(), audit=MagicMock(),
        args=args or {
            "target_url": "http://acme.com/search",
            "original_payload": "1 UNION SELECT 1",
            "payload_kind": "sqli",
        },
        timeout_s=5,
    )
    ctx.http = fake_http  # type: ignore[method-assign]
    return ctx, http_spy


# --- Argument validation ----------------------------------------------


def test_step_fails_without_target_url() -> None:
    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={"original_payload": "x", "payload_kind": "sqli"},
    )
    out = step_waf_bypass_cascade(ctx)
    assert out.passed is False
    assert "target_url" in out.message


def test_step_fails_without_original_payload() -> None:
    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={"target_url": "http://x/", "payload_kind": "sqli"},
    )
    out = step_waf_bypass_cascade(ctx)
    assert out.passed is False
    assert "payload" in out.message.lower()


# --- Initial probe -----------------------------------------------------


def test_step_returns_no_waf_when_initial_probe_succeeds() -> None:
    """If the original payload isn't even blocked, there's nothing to
    bypass — return passed=False with a clear no-op message."""
    ctx, _ = _ctx(response_by_payload={
        "1 UNION SELECT 1": _http(200, body="<html>data</html>"),
    })
    out = step_waf_bypass_cascade(ctx)
    assert out.passed is False
    assert "not blocked" in out.message.lower() or "no waf" in out.message.lower()


def test_step_returns_no_waf_when_403_but_no_waf_signature() -> None:
    """403 from a normal app isn't a WAF block."""
    ctx, _ = _ctx(response_by_payload={
        "1 UNION SELECT 1": _http(403, headers={"Server": "nginx/1.24"},
                                   body="forbidden"),
    })
    out = step_waf_bypass_cascade(ctx)
    assert out.passed is False
    assert "not blocked" in out.message.lower() or "no waf" in out.message.lower()


# --- Cascade ----------------------------------------------------------


def test_step_finds_working_bypass_and_writes_to_store(
    tmp_path: Path,
) -> None:
    """The original is blocked by Cloudflare. The url_encode variant
    happens to pass. The step records the win in waf_bypasses.jsonl."""
    blocked = _http(403, headers={"Server": "cloudflare", "cf-ray": "abc"},
                    body="Attention Required")

    vault_root = tmp_path / "eng" / "vault"
    vault_root.mkdir(parents=True)

    ctx, http_spy = _ctx(
        response_by_payload={
            # Original payload → blocked
            "1%20UNION%20SELECT%201": blocked,
            "1 UNION SELECT 1": blocked,
            # The url_encode-mutated payload (URL-encoded sees the space → '%20')
            # is sent quoted again into the URL — we just stub: any other
            # payload that doesn't equal the literal original is accepted.
        },
        vault_root=vault_root,
    )
    out = step_waf_bypass_cascade(ctx)
    assert out.passed is True
    assert "url_encode" in out.message.lower() or "bypass" in out.message.lower()
    # The store at <engagements_dir>/waf_bypasses.jsonl picked it up
    store = vault_root.parent.parent / "waf_bypasses.jsonl"
    assert store.exists()
    rows = load_waf_bypasses(store)
    assert len(rows) == 1
    assert rows[0].waf_signature == "cloudflare"
    assert rows[0].payload_kind == "sqli"
    # http_spy was called multiple times: probe + at least one variant
    assert http_spy.call_count >= 2


def test_step_returns_failed_when_no_variant_passes(tmp_path: Path) -> None:
    """Every variant gets blocked → passed=False, no store write."""
    blocked = _http(
        403, headers={"Server": "cloudflare", "cf-ray": "x"},
        body="Attention Required",
    )
    vault_root = tmp_path / "eng" / "vault"
    vault_root.mkdir(parents=True)

    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={
            "target_url": "http://acme.com/search",
            "original_payload": "x",
            "payload_kind": "sqli",
        },
        timeout_s=5,
    )
    ctx.vault.root = vault_root
    ctx.http = lambda *a, **kw: blocked  # type: ignore[method-assign]

    out = step_waf_bypass_cascade(ctx)
    assert out.passed is False
    store = vault_root.parent.parent / "waf_bypasses.jsonl"
    assert not store.exists() or load_waf_bypasses(store) == []


# --- Memoization recall ------------------------------------------------


def test_step_tries_remembered_technique_first(tmp_path: Path) -> None:
    """A previously-stored (cloudflare, sqli) → tab_separator must be the
    FIRST variant the step sends, ahead of the cascade order."""
    blocked = _http(403, headers={"Server": "cloudflare", "cf-ray": "x"},
                    body="Attention Required")
    accepted = _http(200, body="<html>ok</html>")

    vault_root = tmp_path / "eng" / "vault"
    vault_root.mkdir(parents=True)
    store = vault_root.parent.parent / "waf_bypasses.jsonl"
    write_waf_bypass(store, WafBypass(
        waf_signature="cloudflare",
        technique="tab_separator",
        payload_kind="sqli",
        example_payload="UNION\tSELECT",
        engagement="prior",
        ts="2026-01-01T00:00:00+00:00",
    ))

    sent: list[str] = []

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        sent.append(url)
        if len(sent) == 1:
            return blocked            # the probe
        return accepted               # the FIRST variant — should be tab_separator

    ctx = StepContext(
        sandbox=MagicMock(), vault=MagicMock(),
        scope=MagicMock(), audit=MagicMock(),
        args={
            "target_url": "http://acme.com/search",
            "original_payload": "UNION SELECT",
            "payload_kind": "sqli",
        },
        timeout_s=5,
    )
    ctx.vault.root = vault_root
    ctx.http = fake_http  # type: ignore[method-assign]

    out = step_waf_bypass_cascade(ctx)
    assert out.passed is True
    assert "tab_separator" in out.message.lower()
    # The second URL (first variant after probe) must carry the tab.
    assert "%09" in sent[1] or "\t" in sent[1]
