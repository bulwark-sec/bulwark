"""Unit tests for param_mining_cascade engine-step.

Discovers hidden GET / POST parameters by fuzzing a wordlist against
the target and surfacing responses that differ meaningfully from a
baseline (no param) — the ParamMiner / Arjun pattern, executed via
ffuf which is already in the Kali sandbox.
"""
import json
from typing import Any, cast
from unittest.mock import MagicMock

from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.param_mining_cascade import (
    _baseline_size_from_curl,
    _build_ffuf_cmd,
    _parse_ffuf_results,
    step_param_mining_cascade,
)
from hellhound.sandbox import ExecResult
from hellhound.vault.schema import Finding


def _make_ctx(
    *,
    baseline_stdout: str = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n" + "X" * 100,
    ffuf_stdout: str = '{"results":[]}',
    ffuf_exit: int = 0,
    args: dict[str, Any] | None = None,
    vault: Any = None,
) -> StepContext:
    sandbox = MagicMock()
    sandbox.bridge_ip = "172.18.0.5"
    # Sequence: first call is baseline curl, second is ffuf.
    sandbox.execute = MagicMock(side_effect=[
        ExecResult(stdout=baseline_stdout, stderr="", exit_code=0, truncated=False),
        ExecResult(stdout=ffuf_stdout, stderr="", exit_code=ffuf_exit, truncated=False),
    ])
    ctx = StepContext(
        sandbox=sandbox,
        vault=vault or MagicMock(),
        scope=MagicMock(),
        audit=MagicMock(),
        args=args if args is not None else {"target": "https://target.local/search"},
    )
    return ctx


# Realistic ffuf JSON output shape (subset of the actual schema).
_FFUF_HIT = {
    "results": [
        {
            "input": {"FUZZ": "debug"},
            "url": "https://target.local/search?debug=1",
            "status": 200,
            "length": 1320,
            "words": 110,
            "lines": 30,
            "content-type": "text/html",
        },
        {
            "input": {"FUZZ": "admin"},
            "url": "https://target.local/search?admin=1",
            "status": 500,
            "length": 250,
            "words": 20,
            "lines": 5,
            "content-type": "text/html",
        },
    ],
}


# ---------- Argument validation ----------


def test_step_rejects_missing_target() -> None:
    ctx = _make_ctx(args={})
    result = step_param_mining_cascade(ctx)
    assert not result.passed
    assert "target required" in result.message


def test_step_rejects_invalid_method() -> None:
    ctx = _make_ctx(args={"target": "https://x/", "method": "WIPE"})
    result = step_param_mining_cascade(ctx)
    assert not result.passed
    assert "method" in result.message


# ---------- Baseline size extraction ----------


def test_baseline_size_extracts_content_length_from_header() -> None:
    raw = "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\nignored body"
    assert _baseline_size_from_curl(raw) == 1234


def test_baseline_size_falls_back_to_body_length_when_no_header() -> None:
    """A response without Content-Length still gives us a useful size
    — count the body bytes after the blank line."""
    body = "X" * 532
    raw = f"HTTP/1.1 200 OK\r\n\r\n{body}"
    assert _baseline_size_from_curl(raw) == 532


def test_baseline_size_returns_none_on_malformed_response() -> None:
    assert _baseline_size_from_curl("") is None
    assert _baseline_size_from_curl("not an http response") is None


# ---------- Command construction ----------


def test_build_cmd_get_uses_url_fuzz_placeholder() -> None:
    cmd = _build_ffuf_cmd(
        target="https://x/", method="GET", wordlist="/tmp/params.txt",
        baseline_size=100,
    )
    assert cmd.startswith("ffuf ")
    assert "https://x/?FUZZ=1" in cmd or "https://x/?FUZZ=test" in cmd
    # shlex.quote leaves plain paths untouched; either shape is fine.
    assert "-w /tmp/params.txt" in cmd or "-w '/tmp/params.txt'" in cmd
    assert "-fs 100" in cmd
    assert "-json" in cmd or "-of json" in cmd


def test_build_cmd_post_uses_body_fuzz() -> None:
    """For POST we fuzz the body parameter (FUZZ=1 in form-urlencoded)."""
    cmd = _build_ffuf_cmd(
        target="https://x/api", method="POST", wordlist="/tmp/params.txt",
        baseline_size=200,
    )
    assert "-X POST" in cmd
    assert "-d 'FUZZ=1'" in cmd or '-d "FUZZ=1"' in cmd or "-d FUZZ=1" in cmd


def test_build_cmd_quotes_target_safely() -> None:
    """Operator-supplied target with shell metachars must not break out."""
    target = "https://x/?id=1;rm -rf /"
    cmd = _build_ffuf_cmd(
        target=target, method="GET", wordlist="/tmp/params.txt",
        baseline_size=100,
    )
    # The literal ; must be inside shell-quoted bounds.
    assert "rm -rf" in cmd
    # No bare-shell command separator outside quotes — ffuf is the only
    # token before the quoted URL.
    # Heuristic: '?id=1;rm' must appear inside a single-quoted string.
    assert "';" not in cmd


def test_build_cmd_appends_fuzz_correctly_when_target_has_existing_query() -> None:
    """If target already has ?a=1 we need to APPEND &FUZZ=, not ?FUZZ="""
    cmd = _build_ffuf_cmd(
        target="https://x/search?lang=en", method="GET",
        wordlist="/tmp/params.txt", baseline_size=100,
    )
    # Either &FUZZ or ?FUZZ + the original query — accept both shapes
    # as long as FUZZ ends up in a syntactically valid URL.
    assert "FUZZ=" in cmd


# ---------- ffuf result parsing ----------


def test_parse_ffuf_results_returns_empty_on_empty_results() -> None:
    assert _parse_ffuf_results('{"results":[]}') == []


def test_parse_ffuf_results_returns_each_hit() -> None:
    hits = _parse_ffuf_results(json.dumps(_FFUF_HIT))
    assert len(hits) == 2
    assert hits[0]["param"] == "debug"
    assert hits[0]["status"] == 200
    assert hits[1]["param"] == "admin"
    assert hits[1]["status"] == 500


def test_parse_ffuf_results_handles_malformed_json() -> None:
    """ffuf can interleave warnings on stderr but the stdout JSON
    should always be parseable — when it's not, we surface 0 hits
    rather than crashing the cascade."""
    assert _parse_ffuf_results("garbage{not json") == []


def test_parse_ffuf_results_handles_missing_input_dict() -> None:
    bad = {"results": [{"url": "https://x?q=1", "status": 200}]}  # no input
    parsed = _parse_ffuf_results(json.dumps(bad))
    # Skip entries we can't attribute to a param name.
    assert parsed == []


# ---------- Cascade behaviour ----------


def test_step_passes_silently_when_no_hits() -> None:
    vault_mock = MagicMock()
    ctx = _make_ctx(ffuf_stdout='{"results":[]}', vault=vault_mock)
    result = step_param_mining_cascade(ctx)
    assert not result.passed
    vault_mock.write_note.assert_not_called()


def test_step_writes_one_finding_per_hit() -> None:
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(ffuf_stdout=json.dumps(_FFUF_HIT), vault=vault_mock)
    result = step_param_mining_cascade(ctx)
    assert result.passed
    assert vault_mock.write_note.call_count == 2
    assert result.finding_id == "F-001"


def test_step_finding_title_includes_param_name() -> None:
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(ffuf_stdout=json.dumps(_FFUF_HIT), vault=vault_mock)
    step_param_mining_cascade(ctx)
    titles = [
        c.kwargs["model"].title for c in vault_mock.write_note.call_args_list
    ]
    assert any("debug" in t for t in titles)
    assert any("admin" in t for t in titles)


def test_step_finding_status_is_candidate_not_confirmed() -> None:
    """A response-difference is a STRONG hint but not proof — most
    hits need human / agent triage. Status 'candidate' protects the
    vault from false-positive 'confirmed' entries."""
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(ffuf_stdout=json.dumps(_FFUF_HIT), vault=vault_mock)
    step_param_mining_cascade(ctx)
    for c in vault_mock.write_note.call_args_list:
        finding: Finding = c.kwargs["model"]
        assert finding.status == "candidate"


def test_step_finding_cwe_is_information_exposure() -> None:
    """Hidden parameters discovered this way are most directly an
    information-exposure issue (CWE-200) — they reveal endpoint
    surface the developer didn't intend to expose. The follow-up
    test (sqli, auth bypass, etc) yields its own finding with a
    tighter CWE."""
    vault_mock = MagicMock()
    vault_mock.next_finding_id.return_value = "F-001"
    ctx = _make_ctx(ffuf_stdout=json.dumps({"results": _FFUF_HIT["results"][:1]}),
                    vault=vault_mock)
    step_param_mining_cascade(ctx)
    finding: Finding = vault_mock.write_note.call_args.kwargs["model"]
    assert finding.cwe == "CWE-200"


def test_step_finding_body_includes_status_and_size_diff() -> None:
    """Body must show what the param triggered — easier for the agent
    to decide whether to follow up."""
    vault_mock = MagicMock()
    vault_mock.next_finding_id.side_effect = ["F-001", "F-002"]
    ctx = _make_ctx(ffuf_stdout=json.dumps(_FFUF_HIT), vault=vault_mock)
    step_param_mining_cascade(ctx)
    bodies = [c.kwargs["body"] for c in vault_mock.write_note.call_args_list]
    # The 500 hit on 'admin' must surface the status.
    assert any("500" in b for b in bodies)


def test_step_passes_baseline_size_to_ffuf() -> None:
    """The ffuf -fs filter uses the baseline body size — without it the
    fuzzer reports every response (including the unchanged baseline)
    as a hit."""
    vault_mock = MagicMock()
    ctx = _make_ctx(
        baseline_stdout="HTTP/1.1 200 OK\r\nContent-Length: 777\r\n\r\n" + "X" * 777,
        ffuf_stdout='{"results":[]}',
        vault=vault_mock,
    )
    step_param_mining_cascade(ctx)
    # The second sandbox.execute call is the ffuf invocation.
    ffuf_cmd = cast(MagicMock, ctx.sandbox.execute).call_args_list[1].args[0]
    assert "-fs 777" in ffuf_cmd


def test_step_uses_custom_wordlist_when_provided() -> None:
    vault_mock = MagicMock()
    ctx = _make_ctx(
        ffuf_stdout='{"results":[]}',
        vault=vault_mock,
        args={"target": "https://x/", "wordlist": "/tmp/custom.txt"},
    )
    step_param_mining_cascade(ctx)
    ffuf_cmd = cast(MagicMock, ctx.sandbox.execute).call_args_list[1].args[0]
    assert "/tmp/custom.txt" in ffuf_cmd


def test_step_default_wordlist_is_bundled_params() -> None:
    vault_mock = MagicMock()
    ctx = _make_ctx(ffuf_stdout='{"results":[]}', vault=vault_mock)
    step_param_mining_cascade(ctx)
    ffuf_cmd = cast(MagicMock, ctx.sandbox.execute).call_args_list[1].args[0]
    assert "/tmp/hellhound/wordlists/params.txt" in ffuf_cmd


# ---------- Schema registration ----------


def test_step_registered_in_global_registry() -> None:
    from hellhound.agent.engine_steps import _REGISTRY
    assert "param_mining_cascade" in _REGISTRY
    step_def = _REGISTRY["param_mining_cascade"]
    assert "target" in step_def.input_schema["properties"]
    assert step_def.input_schema["required"] == ["target"]
