"""Sandbox VPN-sidecar mode: share a sidecar's netns and resolve tun0 as the
reachable callback address.

Docker is mocked. We assert that (a) start() joins the sidecar netns via
`network=container:<name>` and skips bridge bootstrapping, and (b) bridge_ip
returns the tun0 IP in sidecar mode but the docker bridge IP otherwise — the
single seam that makes all callback code work against VPN targets.
"""
from unittest.mock import MagicMock, patch

from hellhound.sandbox.docker_sandbox import DEFAULT_IMAGE, DEFAULT_NETWORK, Sandbox


def _exec_result(stdout: bytes) -> MagicMock:
    r = MagicMock()
    r.output = stdout
    r.exit_code = 0
    return r


def test_start_joins_sidecar_netns_and_skips_bridge_bootstrap() -> None:
    container = MagicMock()
    client = MagicMock()
    client.containers.run.return_value = container
    client.images.list.return_value = [object()]  # image already present
    with patch("hellhound.sandbox.docker_sandbox._docker_client", return_value=client):
        sb = Sandbox.default(netns_container="hellhound-vpn-abcd")
        sb.start()

    kw = client.containers.run.call_args.kwargs
    assert kw["network"] == "container:hellhound-vpn-abcd"
    # No bridge network creation in netns mode.
    client.networks.create.assert_not_called()


def test_bridge_ip_returns_tun0_in_sidecar_mode() -> None:
    container = MagicMock()
    container.exec_run.return_value = _exec_result(
        b"7: tun0    inet 10.10.14.23/23 brd 10.10.15.255 scope global tun0"
    )
    client = MagicMock()
    client.containers.run.return_value = container
    client.images.list.return_value = [object()]
    with patch("hellhound.sandbox.docker_sandbox._docker_client", return_value=client):
        sb = Sandbox.default(netns_container="hellhound-vpn-abcd")
        sb.start()
        assert sb.bridge_ip == "10.10.14.23"
    # bridge_ip read tun0 from inside the netns, not docker attrs.
    container.reload.assert_not_called()


def test_bridge_ip_raises_when_tun0_down_in_sidecar_mode() -> None:
    container = MagicMock()
    container.exec_run.return_value = _exec_result(b"")  # tun0 absent
    client = MagicMock()
    client.containers.run.return_value = container
    client.images.list.return_value = [object()]
    with patch("hellhound.sandbox.docker_sandbox._docker_client", return_value=client):
        sb = Sandbox.default(netns_container="hellhound-vpn-abcd")
        sb.start()
        try:
            _ = sb.bridge_ip
        except RuntimeError as e:
            assert "tun0" in str(e)
        else:
            raise AssertionError("expected RuntimeError when tun0 is down")


def test_bridge_ip_uses_docker_bridge_without_sidecar() -> None:
    container = MagicMock()
    container.attrs = {
        "NetworkSettings": {"Networks": {DEFAULT_NETWORK: {"IPAddress": "172.18.0.5"}}}
    }
    client = MagicMock()
    client.containers.run.return_value = container
    client.images.list.return_value = [object()]
    client.networks.list.return_value = [object()]  # ops-net exists
    with patch("hellhound.sandbox.docker_sandbox._docker_client", return_value=client):
        sb = Sandbox.default()  # no sidecar
        sb.start()
        assert sb.bridge_ip == "172.18.0.5"

    kw = client.containers.run.call_args.kwargs
    assert kw["network"] == DEFAULT_NETWORK
    assert kw["image"] == DEFAULT_IMAGE
