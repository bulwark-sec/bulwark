"""A confirmed finding's HTTP evidence must show SUCCESS, not a rejection.

The Principal run marked a JWT "auth bypass" as confirmed (CVSS 9.1) whose only
HTTP evidence was a 403 — a denial, not a successful access. A 4xx (401/403
denied, 404 absent) can no longer satisfy the confirmed-evidence bar; 2xx/3xx
(access) and 5xx (server error, e.g. error-based SQLi) still do.
"""
import pytest

from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.vault.schema import (
    CommandEvidence,
    Finding,
    FindingStatus,
    HttpRequestEvidence,
)


def _finding_with_status(status: int, *, fstatus: FindingStatus = "confirmed") -> Finding:
    return Finding(
        id="F-001", title="x", host="h", port=80, cvss=8.0, status=fstatus,
        evidence=[HttpRequestEvidence(method="GET", url="/x", status=status, excerpt="e")],
    )


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 429])
def test_confirmed_4xx_only_is_rejected(status: int) -> None:
    errs = _finding_with_status(status).completeness_errors()
    assert errs, f"{status} should not confirm"
    assert "reject" in errs[0].lower() or "4xx" in errs[0].lower()


@pytest.mark.parametrize("status", [200, 201, 204, 301, 302, 500, 502])
def test_confirmed_2xx_3xx_5xx_is_accepted(status: int) -> None:
    assert _finding_with_status(status).completeness_errors() == []


def test_confirmed_command_evidence_still_accepted() -> None:
    f = Finding(
        id="F-001", title="x", host="h", port=80, cvss=8.0, status="confirmed",
        evidence=[CommandEvidence(cmd="id", output_excerpt="uid=0(root)")],
    )
    assert f.completeness_errors() == []


def test_candidate_with_4xx_is_fine() -> None:
    """candidate only needs non-empty evidence — a 403 is acceptable there."""
    assert _finding_with_status(403, fstatus="candidate").completeness_errors() == []


def test_validate_finding_raises_on_4xx_confirmed() -> None:
    with pytest.raises(EvidenceError):
        validate_finding(_finding_with_status(403))


def test_the_principal_case_403_bypass_now_blocked() -> None:
    """Reproduce the exact Principal F-002 shape: a 403 'Admin role required'
    sold as a confirmed auth bypass — must now be flagged incomplete."""
    f = Finding(
        id="F-002", title="JWT alg=none bypass", host="10.129.15.42", port=8080,
        cvss=9.1, status="confirmed", cwe="CWE-347",
        evidence=[HttpRequestEvidence(
            method="GET", url="/api/users", status=403,
            excerpt='{"message":"Admin role required"}',
        )],
    )
    assert f.completeness_errors()
