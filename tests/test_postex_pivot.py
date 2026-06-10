"""Tests for Pivot — SSH dynamic forwarding + smart routing + CIDR security gate."""
from unittest.mock import MagicMock

import pytest

from hellhound.config import Scope
from hellhound.postex.pivot import Pivot


@pytest.fixture
def fake_sandbox() -> MagicMock:
    sb = MagicMock()
    sb._sessions = {}
    return sb


def test_pivot_start_ssh_dynamic_runs_ssh_command(fake_sandbox: MagicMock) -> None:
    fake_session = MagicMock()
    fake_sandbox._sessions = {"sess1": fake_session}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])

    pivot = Pivot.start(
        sandbox=fake_sandbox, pivot_id="P1",
        via_session="sess1", target_cidr="10.0.0.0/24",
        mode="ssh-dynamic", scope=scope,
    )
    assert pivot.pivot_id == "P1"
    assert pivot.socks_port > 0
    fake_session.run.assert_called()


def test_pivot_start_refuses_out_of_scope_cidr(fake_sandbox: MagicMock) -> None:
    """If target_cidr isn't a subset of scope.ips, Pivot.start raises."""
    fake_sandbox._sessions = {"sess1": MagicMock()}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    with pytest.raises(ValueError, match="out of scope"):
        Pivot.start(
            sandbox=fake_sandbox, pivot_id="P1",
            via_session="sess1", target_cidr="192.168.0.0/24",
            mode="ssh-dynamic", scope=scope,
        )


def test_pivot_smart_route_matches_pivoted_cidr(fake_sandbox: MagicMock) -> None:
    """smart_route returns the SOCKS port if the target IP is in pivot.target_cidr."""
    fake_sandbox._sessions = {"sess1": MagicMock()}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    pivot = Pivot.start(
        sandbox=fake_sandbox, pivot_id="P1",
        via_session="sess1", target_cidr="10.0.0.0/24",
        mode="ssh-dynamic", scope=scope,
    )
    assert pivot.smart_route("http://10.0.0.5:80") == pivot.socks_port


def test_pivot_smart_route_returns_none_for_external_target(fake_sandbox: MagicMock) -> None:
    fake_sandbox._sessions = {"sess1": MagicMock()}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    pivot = Pivot.start(
        sandbox=fake_sandbox, pivot_id="P1",
        via_session="sess1", target_cidr="10.0.0.0/24",
        mode="ssh-dynamic", scope=scope,
    )
    assert pivot.smart_route("http://8.8.8.8/") is None


def test_pivot_stop_kills_ssh_via_session(fake_sandbox: MagicMock) -> None:
    fake_session = MagicMock()
    fake_sandbox._sessions = {"sess1": fake_session}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    pivot = Pivot.start(
        sandbox=fake_sandbox, pivot_id="P1",
        via_session="sess1", target_cidr="10.0.0.0/24",
        mode="ssh-dynamic", scope=scope,
    )
    pivot.stop()
    cmds = [c.args[0] for c in fake_session.run.call_args_list]
    assert any("kill" in cmd or "pkill" in cmd for cmd in cmds)


def test_pivot_unknown_via_session_raises(fake_sandbox: MagicMock) -> None:
    """If via_session isn't in sandbox._sessions, start() raises before any side effect."""
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    with pytest.raises(ValueError, match="unknown via_session"):
        Pivot.start(
            sandbox=fake_sandbox, pivot_id="P1",
            via_session="nonexistent", target_cidr="10.0.0.0/24",
            mode="ssh-dynamic", scope=scope,
        )


def test_pivot_unknown_mode_raises(fake_sandbox: MagicMock) -> None:
    fake_sandbox._sessions = {"sess1": MagicMock()}
    scope = Scope(domains=[], ips=["10.0.0.0/16"], excluded=[])
    with pytest.raises(ValueError, match="not implemented"):
        Pivot.start(
            sandbox=fake_sandbox, pivot_id="P1",
            via_session="sess1", target_cidr="10.0.0.0/24",
            mode="chisel", scope=scope,
        )
