"""Evidence discipline on the engine-step path.

Cascades build Finding objects and write them straight to the vault, bypassing
the write_note handler's completeness gate. validate_finding() re-imposes the
same bar; http_status_from() gives cascades the real response code so they stop
fabricating placeholders. The schema is also hardened so a fabricated status=0
no longer counts as reproducible proof.
"""
import pytest

from hellhound.agent.engine_steps._finding import (
    EvidenceError,
    http_status_from,
    validate_finding,
)
from hellhound.vault.schema import (
    CommandEvidence,
    Finding,
    HttpRequestEvidence,
    ObservationEvidence,
)


def _finding(**over: object) -> Finding:
    base: dict[str, object] = dict(
        id="F-001", title="x", host="h.htb", port=80, cvss=9.0,
        status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url="/x", status=200, excerpt="hit")],
    )
    base.update(over)
    return Finding(**base)  # type: ignore[arg-type]


# --- validate_finding ---------------------------------------------------


def test_validate_finding_returns_for_real_http_evidence() -> None:
    f = _finding()
    assert validate_finding(f) is f


def test_validate_finding_returns_for_command_evidence() -> None:
    f = _finding(evidence=[CommandEvidence(cmd="id", output_excerpt="uid=0(root)")])
    assert validate_finding(f) is f


def test_validate_finding_raises_on_confirmed_observation_only() -> None:
    f = _finding(evidence=[ObservationEvidence(text="looked vulnerable")])
    with pytest.raises(EvidenceError) as ei:
        validate_finding(f)
    assert ei.value.errors  # carries the field-level reasons


def test_validate_finding_raises_on_fabricated_zero_status() -> None:
    """The exact smoking gun: HttpRequestEvidence(status=0) must NOT pass."""
    f = _finding(evidence=[HttpRequestEvidence(method="GET", url="/x", status=0, excerpt="oob")])
    with pytest.raises(EvidenceError):
        validate_finding(f)


def test_validate_finding_raises_on_empty_evidence_even_for_candidate() -> None:
    f = _finding(status="candidate", evidence=[])
    with pytest.raises(EvidenceError):
        validate_finding(f)


def test_validate_finding_allows_candidate_with_observation() -> None:
    """A candidate needs SOME evidence but not reproducible proof."""
    f = _finding(status="candidate", evidence=[ObservationEvidence(text="suspected")])
    assert validate_finding(f) is f


# --- schema hardening (fabricated status no longer counts) ---------------


def test_schema_confirmed_rejects_zero_status() -> None:
    f = _finding(evidence=[HttpRequestEvidence(method="GET", url="/x", status=0, excerpt="x")])
    errs = f.completeness_errors()
    assert errs and "reproducible" in errs[0].lower()


def test_schema_confirmed_rejects_out_of_range_status() -> None:
    f = _finding(evidence=[HttpRequestEvidence(method="GET", url="/x", status=999, excerpt="x")])
    assert f.completeness_errors()


def test_schema_confirmed_accepts_real_status() -> None:
    f = _finding(evidence=[HttpRequestEvidence(method="GET", url="/x", status=200, excerpt="x")])
    assert f.completeness_errors() == []


# --- http_status_from ---------------------------------------------------


def test_http_status_from_parses_http1() -> None:
    assert http_status_from("HTTP/1.1 200 OK\r\nServer: x\r\n\r\nbody") == 200


def test_http_status_from_parses_http2() -> None:
    assert http_status_from("HTTP/2 404 \r\n\r\nnope") == 404


def test_http_status_from_handles_leading_noise() -> None:
    assert http_status_from("* connected\nHTTP/1.1 503 Service Unavailable\n") == 503


def test_http_status_from_none_on_no_status_line() -> None:
    assert http_status_from("just some body, no headers") is None


def test_http_status_from_none_on_empty_and_none() -> None:
    assert http_status_from("") is None
    assert http_status_from(None) is None
