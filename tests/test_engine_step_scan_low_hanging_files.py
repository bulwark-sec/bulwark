"""Unit tests for scan_low_hanging_files engine-step."""
from typing import Any
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.scan_low_hanging_files import (
    PATHS,
    step_scan_low_hanging_files,
)
from hellhound.sandbox import ExecResult


def _ctx(http_responses: dict[str, str]) -> StepContext:
    sandbox = MagicMock()
    sandbox._listeners = {}
    sandbox._sessions = {}
    sandbox.bridge_ip = "172.18.0.5"
    ctx = StepContext(
        sandbox=sandbox, vault=MagicMock(), scope=MagicMock(), audit=MagicMock(),
        args={"target": "http://10.129.50.1"},
    )

    def fake_http(method: str, url: str, **kw: Any) -> ExecResult:
        for path, body in http_responses.items():
            # Match exact path at the end of URL (after /)
            if url.endswith("/" + path):
                status_line = "HTTP/1.1 200 OK" if body else "HTTP/1.1 404"
                return ExecResult(
                    stdout=f"{status_line}\nContent-Length: {len(body)}\n\n{body}",
                    stderr="", exit_code=0, truncated=False,
                )
        return ExecResult(stdout="HTTP/1.1 404\n", stderr="", exit_code=0, truncated=False)

    ctx.http = fake_http  # type: ignore[method-assign]
    return ctx


def test_paths_include_canonical_exposures() -> None:
    """Sanity: the path list covers .git, .env, robots, admin, phpinfo, backup."""
    for canonical in (".git/HEAD", ".env", "robots.txt", "phpinfo.php", "backup.zip"):
        assert canonical in PATHS, f"missing canonical path: {canonical}"


def test_soft404_spa_catchall_yields_no_findings() -> None:
    """A SPA that returns 200 + the same index for EVERY path must not produce
    a finding per probed path. Regression for the OWASP Juice Shop real run."""
    from hellhound.agent.engine_steps.scan_low_hanging_files import step_scan_low_hanging_files

    index = "<!doctype html><html><body>OWASP Juice Shop</body></html>"
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-001"
    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=MagicMock(), audit=MagicMock(),
        args={"target": "http://172.18.0.2:3000"},
    )

    def catchall(method: str, url: str, **kw: Any) -> ExecResult:
        # every path — including the soft-404 probe — returns 200 + the index
        return ExecResult(
            stdout=f"HTTP/1.1 200 OK\nContent-Length: {len(index)}\n\n{index}",
            stderr="", exit_code=0, truncated=False,
        )

    ctx.http = catchall  # type: ignore[method-assign]
    result = step_scan_low_hanging_files(ctx)
    assert result.passed is False
    vault.write_note.assert_not_called()


def test_step_returns_passed_with_finding_when_git_exposed() -> None:
    """A 200 response on .git/HEAD is a HIGH-impact finding (CWE-538)."""
    vault = MagicMock()
    vault.next_finding_id.return_value = "F-001"
    ctx = _ctx({".git/HEAD": "ref: refs/heads/main"})
    ctx.vault = vault

    result = step_scan_low_hanging_files(ctx)

    assert result.passed is True
    assert result.finding_id == "F-001"
    vault.write_note.assert_called()
    written = vault.write_note.call_args
    assert "git" in written.kwargs["path"].lower() or ".git" in written.kwargs["body"].lower()


def test_step_returns_failed_when_all_404() -> None:
    """No path responds 200 → passed=False, no Finding."""
    ctx = _ctx({})
    ctx.vault = MagicMock()
    result = step_scan_low_hanging_files(ctx)
    assert result.passed is False
    ctx.vault.write_note.assert_not_called()


def test_step_aggregates_multiple_hits_into_evidence() -> None:
    """Multiple 200s show in the StepResult.evidence list as separate observations."""
    vault = MagicMock()
    vault.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _ctx({".git/HEAD": "ref: refs/heads/main", ".env": "DB_PASSWORD=secret"})
    ctx.vault = vault
    result = step_scan_low_hanging_files(ctx)
    assert result.passed is True
    # 2 hits → 2 evidence observations + 2 write_note calls
    assert vault.write_note.call_count == 2
