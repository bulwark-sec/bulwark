"""Tests for EgressGuard."""
from unittest.mock import MagicMock

import pytest

from hellhound.config import Egress
from hellhound.guards.egress import EgressDrift, EgressGuard


def test_verify_matches_expected_ip() -> None:
    fetch = MagicMock(return_value="185.213.155.74")
    guard = EgressGuard(
        Egress(provider="mullvad", expected_ip="185.213.155.74"),
        fetcher=fetch,
    )
    guard.verify()  # no exception
    fetch.assert_called_once()


def test_verify_mismatch_raises() -> None:
    fetch = MagicMock(return_value="8.8.8.8")
    guard = EgressGuard(
        Egress(provider="mullvad", expected_ip="185.213.155.74"),
        fetcher=fetch,
    )
    with pytest.raises(EgressDrift, match=r"8\.8\.8\.8"):
        guard.verify()


def test_continuous_check_detects_drift() -> None:
    fetch = MagicMock(side_effect=["185.213.155.74", "185.213.155.74", "8.8.8.8"])
    guard = EgressGuard(
        Egress(provider="mullvad", expected_ip="185.213.155.74"),
        fetcher=fetch,
    )
    guard.verify()
    guard.verify()
    with pytest.raises(EgressDrift):
        guard.verify()


def _mock_sandbox(stdout: str, exit_code: int = 0) -> MagicMock:
    from hellhound.sandbox import ExecResult

    sb = MagicMock()
    sb.execute.return_value = ExecResult(
        stdout=stdout, stderr="", exit_code=exit_code, truncated=False
    )
    return sb


def test_verify_from_sandbox_ok() -> None:
    sb = _mock_sandbox("185.213.155.74\n")
    guard = EgressGuard(Egress(provider="mullvad", expected_ip="185.213.155.74"))
    assert guard.verify_from_sandbox(sb) == "185.213.155.74"
    sb.execute.assert_called_once()
    cmd = sb.execute.call_args.args[0]
    assert "curl" in cmd
    assert "ifconfig.me" in cmd


def test_verify_from_sandbox_drift_raises() -> None:
    sb = _mock_sandbox("8.8.8.8\n")
    guard = EgressGuard(Egress(provider="mullvad", expected_ip="185.213.155.74"))
    with pytest.raises(EgressDrift, match=r"container.*8\.8\.8\.8"):
        guard.verify_from_sandbox(sb)


def test_verify_from_sandbox_curl_fail_raises() -> None:
    sb = _mock_sandbox("curl: (28) Connection timed out", exit_code=28)
    guard = EgressGuard(Egress(provider="mullvad", expected_ip="185.213.155.74"))
    with pytest.raises(EgressDrift, match="check failed in container"):
        guard.verify_from_sandbox(sb)


def test_verify_from_sandbox_ignores_stderr_noise() -> None:
    """L1: stdout+stderr are merged in the sandbox (demux=False), so a curl
    warning line must not break the exact match. The IP token is extracted from
    the output and checked, rather than comparing the whole blob."""
    sb = _mock_sandbox("Warning: random seed unavailable\n185.213.155.74\n")
    guard = EgressGuard(Egress(provider="mullvad", expected_ip="185.213.155.74"))
    assert guard.verify_from_sandbox(sb) == "185.213.155.74"
