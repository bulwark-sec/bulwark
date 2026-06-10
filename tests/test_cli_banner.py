"""Tests for the CLI banner."""
from hellhound.cli_banner import LOGO, render_banner


def test_logo_has_placeholders() -> None:
    """LOGO template needs the line-rule + version + tagline placeholders."""
    assert "{LINE}" in LOGO
    assert "{version}" in LOGO
    assert "{tagline}" in LOGO


def test_render_banner_writes_to_stdout(capsys) -> None:  # type: ignore[no-untyped-def]
    render_banner(version="0.1.0")
    out = capsys.readouterr().out
    assert "█" in out  # the block-letter BULWARK wordmark rendered
    assert "0.1.0" in out
    assert "AUTHORIZED ENGAGEMENT" in out


def test_render_banner_includes_status_lines(capsys) -> None:  # type: ignore[no-untyped-def]
    render_banner(
        version="0.1.0",
        egress_ip="1.2.3.4",
        sandbox_id="kali-abc",
        scope_summary="3 domains",
        budget="$10.00",
        profile="stealth",
        model="claude-sonnet-4-6",
        vault_path="/tmp/vault",
    )
    out = capsys.readouterr().out
    assert "1.2.3.4" in out
    assert "kali-abc" in out
    assert "3 domains" in out
    assert "$10.00" in out
    assert "stealth" in out
    assert "claude-sonnet-4-6" in out
    assert "/tmp/vault" in out
