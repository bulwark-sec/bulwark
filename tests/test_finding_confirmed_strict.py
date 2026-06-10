"""A Finding with status='confirmed' must carry actually-reproducible
evidence — at minimum one HTTP request with a status code OR one command
with both a command and an output excerpt. A standalone observation is
the agent's claim, not a confirmation; allowing it as 'confirmed' lets
the LLM rubber-stamp speculative findings as if they were verified."""

from typing import Any

import pytest

from hellhound.vault.schema import (
    CommandEvidence,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
)


def _f(**kw: Any) -> Finding:
    return Finding(
        id="F-001", title="x", host="h.htb", port=443,
        cvss=5.0, status="confirmed", **kw,
    )


def test_confirmed_with_only_observation_is_rejected() -> None:
    f = _f(evidence=[ObservationEvidence(text="I think this is exploitable")])
    errs = f.completeness_errors()
    assert errs, "an observation alone is not proof — must be flagged"
    msg = " ".join(errs).lower()
    assert "confirmed" in msg
    assert ("http_request" in msg) or ("command" in msg)


def test_confirmed_with_http_request_with_status_passes() -> None:
    f = _f(evidence=[HttpRequestEvidence(
        method="GET", url="/admin", status=200, excerpt="<html>...</html>",
    )])
    assert f.completeness_errors() == []


def test_confirmed_with_http_request_missing_status_is_rejected() -> None:
    """A request with no status code wasn't actually sent — just templated."""
    f = _f(evidence=[HttpRequestEvidence(method="GET", url="/admin")])
    errs = f.completeness_errors()
    assert errs, "http_request without status is not proof of execution"


def test_confirmed_with_command_with_output_passes() -> None:
    f = _f(evidence=[CommandEvidence(
        cmd="sqlmap --batch ...", output_excerpt="injection point: id (POST)",
    )])
    assert f.completeness_errors() == []


def test_confirmed_with_command_missing_output_is_rejected() -> None:
    """A command we never observed running isn't proof."""
    f = _f(evidence=[CommandEvidence(cmd="nmap -sV target")])
    errs = f.completeness_errors()
    assert errs


def test_candidate_status_keeps_loose_rules() -> None:
    """candidate = hypothesis — observation alone is acceptable."""
    f = Finding(
        id="F-002", title="t", host="h", port=80, cvss=4.0, status="candidate",
        evidence=[ObservationEvidence(text="suspicious pattern in JS bundle")],
    )
    assert f.completeness_errors() == []


def test_confirmed_with_mixed_evidence_passes_if_any_is_strong() -> None:
    """One strong evidence + N observations = still strong."""
    f = _f(evidence=[
        ObservationEvidence(text="context"),
        HttpRequestEvidence(method="GET", url="/x", status=500),
    ])
    assert f.completeness_errors() == []


@pytest.mark.parametrize("status", ["not_exploitable", "false_positive"])
def test_non_confirmed_statuses_keep_loose_rules(status: str) -> None:
    """not_exploitable / false_positive don't need PoC — they're the
    opposite of a confirmed exploit."""
    f = Finding(
        id="F-003", title="t", host="h", port=80, cvss=4.0, status=status,  # type: ignore[arg-type]
        evidence=[ObservationEvidence(text="determined non-exploitable")],
    )
    assert f.completeness_errors() == []
