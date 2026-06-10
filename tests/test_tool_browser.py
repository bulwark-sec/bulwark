"""Unit tests for the `browser` agent tool (Playwright sidecar wrapper).

We mock sandbox.execute + sandbox.upload_text so nothing actually
spawns Chromium during the test run. The Node controller itself is
tested separately (and end-to-end on a real sandbox in the integration
suite — see docker/browser/README integration steps).
"""
import json
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.agent.tools import dispatch_tool
from hellhound.guards.scope import ScopeViolation
from hellhound.sandbox import ExecResult


def _make_sandbox(
    *,
    stdout: str = '{"ok": true, "op": "navigate", "url": "https://target/"}',
    exit_code: int = 0,
) -> MagicMock:
    sandbox = MagicMock()
    sandbox.execute = MagicMock(
        return_value=ExecResult(
            stdout=stdout, stderr="", exit_code=exit_code, truncated=False,
        )
    )
    sandbox.upload_text = MagicMock(return_value=None)
    sandbox.bridge_ip = "172.18.0.5"
    return sandbox


def _make_scope() -> MagicMock:
    scope = MagicMock()
    scope.check = MagicMock(return_value=None)  # passes by default
    return scope


def _dispatch(args: dict[str, Any], **kw: Any) -> tuple[str, bool]:
    sandbox = kw.pop("sandbox", None) or _make_sandbox()
    scope = kw.pop("scope", None) or _make_scope()
    return dispatch_tool(
        "browser", args,
        vault=None, sandbox=sandbox, scope_guard=scope, audit=None,
    )


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------

def test_browser_rejects_unknown_op() -> None:
    content, is_error = _dispatch({"op": "open", "url": "https://target/"})
    assert is_error
    assert "unknown op" in content


def test_browser_rejects_missing_url() -> None:
    content, is_error = _dispatch({"op": "navigate"})
    assert is_error
    assert "url required" in content


def test_browser_evaluate_requires_script() -> None:
    content, is_error = _dispatch({"op": "evaluate", "url": "https://target/"})
    assert is_error
    assert "script required" in content


def test_browser_intercept_xhr_requires_pattern() -> None:
    content, is_error = _dispatch(
        {"op": "intercept_xhr", "url": "https://target/"}
    )
    assert is_error
    assert "pattern required" in content


def test_browser_fill_login_requires_all_credential_fields() -> None:
    base = {"op": "fill_login", "url": "https://target/login"}
    for missing in ("selector_user", "selector_pass", "username", "password"):
        args = {
            **base,
            "selector_user": "#u", "selector_pass": "#p",
            "username": "alice", "password": "Welcome1",
        }
        del args[missing]
        content, is_error = _dispatch(args)
        assert is_error
        assert f"{missing} required" in content


def test_browser_dom_xss_probe_requires_param_and_payload() -> None:
    content, is_error = _dispatch(
        {"op": "dom_xss_probe", "url": "https://target/search"}
    )
    assert is_error
    assert "param required" in content


# ---------------------------------------------------------------------------
# Scope enforcement
# ---------------------------------------------------------------------------

def test_browser_routes_url_through_scope_guard() -> None:
    """Every browser op MUST pass the URL to ScopeGuard.check via a
    synthesised `curl <url>` (same pattern as the http tool)."""
    sandbox = _make_sandbox()
    scope = _make_scope()
    _dispatch({"op": "navigate", "url": "https://target/p"}, sandbox=sandbox, scope=scope)
    assert scope.check.called
    checked = scope.check.call_args.args[0]
    assert "curl" in checked
    assert "https://target/p" in checked


def test_browser_propagates_scope_violation_as_exception() -> None:
    """ScopeGuard.check raises ScopeViolation on out-of-scope; the
    dispatcher catches it and returns it as an error tuple, NOT crashes."""
    sandbox = _make_sandbox()
    scope = _make_scope()
    scope.check.side_effect = ScopeViolation("out of scope: out-of-scope.tld")
    content, is_error = _dispatch(
        {"op": "navigate", "url": "https://out-of-scope.tld/"},
        sandbox=sandbox, scope=scope,
    )
    assert is_error
    assert "out of scope" in content.lower()


# ---------------------------------------------------------------------------
# Sandbox interaction
# ---------------------------------------------------------------------------

def test_browser_uploads_command_json_to_sandbox() -> None:
    """The controller reads from stdin; we materialise the JSON command
    in the sandbox via upload_text + redirect into the node invocation."""
    sandbox = _make_sandbox()
    _dispatch(
        {"op": "navigate", "url": "https://target/p"},
        sandbox=sandbox,
    )
    assert sandbox.upload_text.called
    path_arg, content_arg = sandbox.upload_text.call_args.args
    assert path_arg.startswith("/tmp/hellhound/browser/cmd-")
    assert path_arg.endswith(".json")
    payload = json.loads(content_arg)
    assert payload["op"] == "navigate"
    assert payload["url"] == "https://target/p"


def test_browser_passes_op_specific_args_through() -> None:
    """fill_login args (selectors, creds, submit) must reach the
    controller verbatim."""
    sandbox = _make_sandbox()
    _dispatch(
        {
            "op": "fill_login", "url": "https://target/login",
            "selector_user": "#u", "selector_pass": "#p",
            "username": "alice", "password": "Welcome1",
            "submit_selector": "#go", "session": "engagement-A",
        },
        sandbox=sandbox,
    )
    payload = json.loads(sandbox.upload_text.call_args.args[1])
    assert payload["selector_user"] == "#u"
    assert payload["selector_pass"] == "#p"
    assert payload["username"] == "alice"
    assert payload["password"] == "Welcome1"
    assert payload["submit_selector"] == "#go"
    assert payload["session"] == "engagement-A"


def test_browser_invokes_node_with_stdin_redirect() -> None:
    sandbox = _make_sandbox()
    _dispatch({"op": "navigate", "url": "https://target/"}, sandbox=sandbox)
    exec_cmd = sandbox.execute.call_args.args[0]
    assert exec_cmd.startswith("node ")
    assert "controller.js" in exec_cmd
    assert " < " in exec_cmd  # stdin redirect from the cmd JSON file


# ---------------------------------------------------------------------------
# Output handling
# ---------------------------------------------------------------------------

def test_browser_returns_controller_json_verbatim_when_ok() -> None:
    payload = {
        "ok": True, "op": "navigate", "url": "https://target/",
        "status": 200, "cookies": {"sid": "abc"},
        "console_log": [], "network_log": ["GET /"],
        "html": "<html>hi</html>",
    }
    sandbox = _make_sandbox(stdout=json.dumps(payload))
    content, is_error = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert not is_error
    assert json.loads(content)["status"] == 200


def test_browser_marks_error_when_controller_returns_ok_false() -> None:
    payload = {"ok": False, "op": "navigate", "error": "Timeout 15000ms exceeded"}
    sandbox = _make_sandbox(stdout=json.dumps(payload), exit_code=1)
    content, is_error = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert is_error
    assert "Timeout" in content


def test_browser_marks_error_when_exit_nonzero() -> None:
    sandbox = _make_sandbox(stdout='{"ok": true}', exit_code=2)
    _content, is_error = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert is_error


def test_browser_marks_error_on_empty_output() -> None:
    sandbox = _make_sandbox(stdout="", exit_code=0)
    content, is_error = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert is_error
    assert "empty output" in content


def test_browser_extracts_last_json_line_from_noisy_output() -> None:
    """Playwright sometimes prints debug spam before the controller's
    JSON. The wrapper must pick the LAST non-blank line."""
    noisy = (
        "Some Playwright debug spam\n"
        "Another line\n"
        '{"ok": true, "op": "navigate", "url": "x", "status": 200}\n'
    )
    sandbox = _make_sandbox(stdout=noisy)
    content, is_error = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert not is_error
    parsed = json.loads(content)
    assert parsed["status"] == 200


def test_browser_truncates_huge_response_with_marker() -> None:
    """Defensive cap — the controller already truncates large HTML, but
    we still cap at the wrapper layer in case a future version doesn't."""
    huge = '{"ok": true, "url": "x", "html": "' + "X" * 200_000 + '"}'
    sandbox = _make_sandbox(stdout=huge)
    content, _ = _dispatch(
        {"op": "navigate", "url": "https://target/"}, sandbox=sandbox,
    )
    assert "<truncated" in content
    assert len(content) < 200_000


# ---------------------------------------------------------------------------
# Schema sanity
# ---------------------------------------------------------------------------

def test_browser_appears_in_tool_schemas_with_op_enum() -> None:
    from hellhound.agent.tools import TOOL_SCHEMAS
    browser_schemas = [t for t in TOOL_SCHEMAS if t.name == "browser"]
    assert len(browser_schemas) == 1
    schema = browser_schemas[0].input_schema
    op_enum = schema["properties"]["op"]["enum"]
    assert set(op_enum) == {
        "navigate", "screenshot", "evaluate",
        "intercept_xhr", "fill_login", "dom_xss_probe",
    }
    assert "url" in schema["properties"]
    assert schema["required"] == ["op", "url"]


@pytest.mark.parametrize("op", [
    "navigate", "screenshot", "evaluate",
    "intercept_xhr", "fill_login", "dom_xss_probe",
])
def test_browser_each_op_is_dispatchable(op: str) -> None:
    """Smoke: every documented op makes it past validation when given
    the full set of plausible args."""
    args: dict[str, Any] = {"op": op, "url": "https://target/p"}
    if op == "evaluate":
        args["script"] = "document.title"
    if op == "intercept_xhr":
        args["pattern"] = "/api/"
    if op == "fill_login":
        args.update({
            "selector_user": "#u", "selector_pass": "#p",
            "username": "u", "password": "p",
        })
    if op == "dom_xss_probe":
        args.update({"param": "q", "payload": "<svg onload=alert(1)>"})
    sandbox = _make_sandbox()
    content, _is_error = _dispatch(args, sandbox=sandbox)
    # No exception, and the synthesized scope check happened.
    assert isinstance(content, str)
    # And the JSON command sent to the controller has op set.
    payload = json.loads(sandbox.upload_text.call_args.args[1])
    assert payload["op"] == op
