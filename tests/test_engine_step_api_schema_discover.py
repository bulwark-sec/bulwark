"""Unit tests for the api_schema_discover engine-step (R3)."""
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.api_schema_discover import (
    is_oidc_config,
    parse_openapi,
    sensitive_paths,
    step_api_schema_discover,
)
from hellhound.sandbox import ExecResult
from hellhound.vault import Vault

OPENAPI_DOC = json.dumps({
    "openapi": "3.0.0",
    "info": {"title": "Acme API", "version": "1.2"},
    "paths": {
        "/users/{id}": {"get": {}, "delete": {}},
        "/admin/config": {"post": {}},
        "/health": {"get": {}},
    },
})
OIDC_DOC = json.dumps({
    "issuer": "https://acme.com",
    "authorization_endpoint": "https://acme.com/authorize",
    "token_endpoint": "https://acme.com/token",
})


# ---------- pure helpers ----------

def test_parse_openapi_extracts_paths_and_methods() -> None:
    parsed = parse_openapi(OPENAPI_DOC)
    assert parsed is not None
    assert parsed["title"] == "Acme API"
    by_path = {e["path"]: e["methods"] for e in parsed["paths"]}
    assert by_path["/users/{id}"] == ["DELETE", "GET"]
    assert by_path["/admin/config"] == ["POST"]


def test_parse_openapi_accepts_yaml() -> None:
    yaml_doc = "openapi: 3.0.0\npaths:\n  /ping:\n    get: {}\n"
    parsed = parse_openapi(yaml_doc)
    assert parsed is not None and parsed["paths"][0]["path"] == "/ping"


def test_parse_openapi_rejects_non_schema() -> None:
    assert parse_openapi("<html>not a schema</html>") is None
    assert parse_openapi('{"foo": "bar"}') is None


def test_is_oidc_config() -> None:
    assert is_oidc_config(OIDC_DOC) is True
    assert is_oidc_config('{"paths": {}}') is False


def test_sensitive_paths_flags_admin_and_user() -> None:
    parsed = parse_openapi(OPENAPI_DOC)
    assert parsed is not None
    hot = sensitive_paths(parsed["paths"])
    assert "/users/{id}" in hot
    assert "/admin/config" in hot
    assert "/health" not in hot


# ---------- the cascade (real vault, mocked http) ----------

def _ctx(tmp_path: Path, route: dict[str, str]) -> tuple[StepContext, Vault]:
    vroot = tmp_path / "eng" / "vault"
    for s in ("hosts", "services", "findings", "creds", "notes"):
        (vroot / s).mkdir(parents=True, exist_ok=True)
    vault = Vault(vroot)
    scope = MagicMock()
    scope.stealth_profile = "normal"
    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=scope, audit=MagicMock(),
        args={"target": "http://acme.com"}, timeout_s=180,
    )

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        for suffix, body in route.items():
            if url.endswith(suffix):
                return ExecResult(
                    stdout=f"HTTP/1.1 200 OK\nContent-Type: application/json\n\n{body}",
                    stderr="", exit_code=0, truncated=False,
                )
        return ExecResult(stdout="HTTP/1.1 404 Not Found\n\n", stderr="", exit_code=0, truncated=False)

    ctx.http = fake_http  # type: ignore[method-assign]
    return ctx, vault


def test_step_finds_openapi_writes_finding_and_inventory(tmp_path: Path) -> None:
    ctx, vault = _ctx(tmp_path, {"/openapi.json": OPENAPI_DOC})
    result = step_api_schema_discover(ctx)

    assert result.passed is True
    assert result.finding_id is not None
    # finding note written + inventory note written
    findings = list((vault.root / "findings").glob("*exposed-api-schema*.md"))
    assert findings, "expected an exposed-api-schema finding"
    inv = vault.root / "notes" / "api-schema-acme.com.md"
    assert inv.exists() and "/admin/config" in inv.read_text()
    assert "rest_verb_tampering" in (result.next_hint or "")


def test_step_detects_graphql(tmp_path: Path) -> None:
    ctx, _ = _ctx(tmp_path, {"/graphql": '{"data":{"__typename":"Query"}}'})
    result = step_api_schema_discover(ctx)
    assert result.passed is True
    assert "graphql_introspection_probe" in (result.next_hint or "")


def test_step_detects_oidc(tmp_path: Path) -> None:
    ctx, _ = _ctx(tmp_path, {"/.well-known/openid-configuration": OIDC_DOC})
    result = step_api_schema_discover(ctx)
    assert result.passed is True
    assert "oauth_audit_cascade" in (result.next_hint or "")


def test_step_returns_failed_when_nothing_exposed(tmp_path: Path) -> None:
    ctx, vault = _ctx(tmp_path, {})
    result = step_api_schema_discover(ctx)
    assert result.passed is False
    assert not list((vault.root / "findings").glob("*.md"))


def test_step_is_registered() -> None:
    import hellhound.agent.engine_steps as es
    assert "api_schema_discover" in es._REGISTRY
