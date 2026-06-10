"""R3: jar_decompile_extract cascade.

Harvest hardcoded secrets / DB credentials / keys from a JAR via unzip+grep
of bundled config (resource_scan), MANIFEST version (manifest_inspect →
cve_lookup hint), and decompiled source (decompile_grep, cfr/procyon with a
`strings` fallback). Gives the agent a first-class tool instead of the
hand-rolled Python JAR analysis seen on the Devarea run.
"""
from typing import Any, cast
from unittest.mock import MagicMock

from hellhound.agent.engine_steps import _REGISTRY
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.jar_decompile_extract import (
    _method_manifest_inspect,
    _method_resource_scan,
    step_jar_decompile_extract,
)
from hellhound.guards import ScopeViolation
from hellhound.sandbox import ExecResult


def _ctx(
    exec_stdout: str = "",
    *,
    exec_sequence: list[str] | None = None,
    args: dict[str, Any] | None = None,
    scope: MagicMock | None = None,
    mock_exec: bool = True,
) -> StepContext:
    sandbox = MagicMock()
    sandbox._sessions = {}
    sandbox._listeners = {}
    ctx = StepContext(
        sandbox=sandbox,
        vault=MagicMock(),
        scope=scope or MagicMock(),
        audit=MagicMock(),
        args=args or {"jar_path": "/tmp/app.jar"},
    )
    cast(Any, ctx.vault).next_finding_id.return_value = "F-001"
    if mock_exec:
        if exec_sequence is not None:
            # Ordered exec results: unzip, resource-grep, manifest-cat,
            # decompile-grep. Lets a test feed an empty grep but a real
            # manifest without the manifest leaking into the grep parse.
            ctx.exec = MagicMock(  # type: ignore[method-assign]
                side_effect=[
                    ExecResult(stdout=s, stderr="", exit_code=0, truncated=False)
                    for s in exec_sequence
                ],
            )
        else:
            ctx.exec = MagicMock(  # type: ignore[method-assign]
                return_value=ExecResult(
                    stdout=exec_stdout, stderr="", exit_code=0, truncated=False,
                ),
            )
    return ctx


def test_jar_cascade_registers_in_registry() -> None:
    assert "jar_decompile_extract" in _REGISTRY


def test_resource_scan_finds_jdbc_credential() -> None:
    grep_out = (
        "x/application.properties:12:"
        "spring.datasource.url=jdbc:mysql://db.internal:3306/app\n"
        "x/application.properties:13:spring.datasource.password=S3cr3tP@ss\n"
    )
    ctx = _ctx(grep_out)
    hits = _method_resource_scan(ctx, extracted="/tmp/x")
    assert hits
    cats = {h.category for h in hits}
    assert "db_credential" in cats
    assert "hardcoded_credential" in cats


def test_manifest_inspect_parses_title_and_version() -> None:
    manifest = (
        "Manifest-Version: 1.0\n"
        "Implementation-Title: struts2-core\n"
        "Implementation-Version: 2.5.10\n"
    )
    ctx = _ctx(manifest)
    title, version = _method_manifest_inspect(ctx, extracted="/tmp/x")
    assert title == "struts2-core"
    assert version == "2.5.10"


def test_jar_cascade_writes_finding_on_secret() -> None:
    grep_out = "x/application.properties:5:db.password=hunter2\n"
    ctx = _ctx(grep_out)
    vault = cast(Any, ctx.vault)
    vault.next_finding_id.return_value = "F-007"
    result = step_jar_decompile_extract(ctx)
    assert result.passed is True
    assert vault.write_note.called
    assert result.finding_id == "F-007"


def test_jar_cascade_no_secrets_returns_passed_false() -> None:
    ctx = _ctx("")  # every exec returns empty -> no hits, no manifest
    result = step_jar_decompile_extract(ctx)
    assert result.passed is False
    assert not cast(Any, ctx.vault).write_note.called


def test_jar_cascade_manifest_feeds_cve_lookup_hint() -> None:
    # No secrets (empty greps), but a manifest version -> next_hint points
    # at cve_lookup. Order: unzip, resource-grep, manifest-cat, decompile-grep.
    manifest = "Implementation-Title: jenkins-core\nImplementation-Version: 2.46\n"
    ctx = _ctx(exec_sequence=["", "", manifest, ""])
    result = step_jar_decompile_extract(ctx)
    assert result.passed is False
    assert result.next_hint is not None
    assert "cve_lookup" in result.next_hint
    assert "jenkins-core" in result.next_hint


def test_jar_cascade_rejects_out_of_scope_url() -> None:
    scope = MagicMock()
    scope.check.side_effect = ScopeViolation("host 'evil.com' is excluded")
    ctx = _ctx(
        args={"jar_url": "http://evil.com/app.jar"}, scope=scope, mock_exec=False,
    )
    result = step_jar_decompile_extract(ctx)
    assert result.passed is False
    assert "scope" in result.message.lower()
