"""VpnSidecar — privileged openvpn companion whose netns the sandbox shares.

All Docker calls are mocked: we assert the container is launched with the exact
privileges the tunnel needs (NET_ADMIN + /dev/net/tun) and that tun0 IP parsing
/ wait logic behave. No real container or VPN is touched.
"""
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from hellhound.sandbox.vpn_sidecar import VpnSidecar, VpnSidecarError


def _exec_result(output: bytes, exit_code: int = 0) -> MagicMock:
    r = MagicMock()
    r.output = output
    r.exit_code = exit_code
    return r


def _client_with_container(container: MagicMock) -> MagicMock:
    client = MagicMock()
    client.containers.run.return_value = container
    client.containers.list.return_value = []  # no stale sidecars to sweep
    return client


_TUN0 = b"7: tun0    inet 10.10.14.23/23 brd 10.10.15.255 scope global tun0\\       valid_lft forever"


def test_start_uses_net_admin_tun_device_and_ro_mount(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\nremote vpn.htb 1337\n")
    container = MagicMock()
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        VpnSidecar().start(ovpn)

    kw = client.containers.run.call_args.kwargs
    assert kw["cap_add"] == ["NET_ADMIN"]
    assert kw["devices"][0].startswith("/dev/net/tun")
    assert kw["detach"] is True and kw["remove"] is True
    # .ovpn mounted read-only at the fixed bind path
    bind = next(iter(kw["volumes"].values()))
    assert bind["bind"] == "/etc/openvpn/hellhound.ovpn"
    assert bind["mode"] == "ro"
    # openvpn launched against that config
    assert kw["command"][:2] == ["openvpn", "--config"]
    assert kw["command"][2] == "/etc/openvpn/hellhound.ovpn"


def test_start_sweeps_stale_sidecars_before_launching(tmp_path: Path) -> None:
    """A sidecar left over from a crashed run would steal the single HTB VPN
    tunnel (the smarthire.htb 'unreachable mid-run' bug). start() force-removes
    every pre-existing hellhound-vpn-* container first."""
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    stale1, stale2 = MagicMock(), MagicMock()
    container = MagicMock()
    client = _client_with_container(container)
    client.containers.list.return_value = [stale1, stale2]
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        VpnSidecar().start(ovpn)

    client.containers.list.assert_called_once_with(
        all=True, filters={"name": "hellhound-vpn-"}
    )
    stale1.remove.assert_called_once_with(force=True)
    stale2.remove.assert_called_once_with(force=True)
    client.containers.run.assert_called_once()  # the new sidecar still launched


def test_start_sweep_failure_does_not_block_launch(tmp_path: Path) -> None:
    """A daemon hiccup during the stale-sidecar sweep must not abort the run."""
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    client = _client_with_container(MagicMock())
    client.containers.list.side_effect = RuntimeError("docker daemon hiccup")
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        VpnSidecar().start(ovpn)  # must not raise
    client.containers.run.assert_called_once()


def test_start_missing_ovpn_raises(tmp_path: Path) -> None:
    with patch("hellhound.sandbox.vpn_sidecar._docker_client") as dc:
        with pytest.raises(VpnSidecarError, match="ovpn config not found"):
            VpnSidecar().start(tmp_path / "nope.ovpn")
        dc.assert_not_called()


def test_tun_ip_parses_ip_addr(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    container = MagicMock()
    container.exec_run.return_value = _exec_result(_TUN0)
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        s = VpnSidecar()
        s.start(ovpn)
        assert s.tun_ip == "10.10.14.23"


def test_tun_ip_raises_when_no_address(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    container = MagicMock()
    container.exec_run.return_value = _exec_result(b"")  # tun0 not up yet
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        s = VpnSidecar()
        s.start(ovpn)
        with pytest.raises(VpnSidecarError, match="no IPv4"):
            _ = s.tun_ip


def test_wait_tun_up_retries_then_succeeds(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    container = MagicMock()
    # two empty polls, then tun0 comes up
    container.exec_run.side_effect = [
        _exec_result(b""),
        _exec_result(b""),
        _exec_result(_TUN0),
    ]
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client), \
            patch("hellhound.sandbox.vpn_sidecar.time.sleep") as sleep_mock:
        s = VpnSidecar()
        s.start(ovpn)
        assert s.wait_tun_up(timeout=30, poll_interval=1) == "10.10.14.23"
        assert sleep_mock.call_count == 2  # slept twice before the 3rd poll hit


def test_wait_tun_up_timeout_raises_with_log_tail(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    container = MagicMock()
    # tun never comes up; final exec is the openvpn log fetch
    container.exec_run.side_effect = (
        [_exec_result(b"")] * 3 + [_exec_result(b"AUTH_FAILED")]
    )
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client), \
            patch("hellhound.sandbox.vpn_sidecar.time.sleep"):
        s = VpnSidecar()
        s.start(ovpn)
        with pytest.raises(VpnSidecarError, match="did not come up"):
            s.wait_tun_up(timeout=2, poll_interval=1)


def test_stop_is_idempotent(tmp_path: Path) -> None:
    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    container = MagicMock()
    client = _client_with_container(container)
    with patch("hellhound.sandbox.vpn_sidecar._docker_client", return_value=client):
        s = VpnSidecar()
        s.stop()  # before start: no-op, must not raise
        s.start(ovpn)
        s.stop()
        s.stop()  # second stop: no-op
    container.stop.assert_called_once()
