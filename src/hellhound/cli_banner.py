"""BULWARK startup banner. Rendered with rich for color."""
from rich.console import Console
from rich.text import Text

LOGO = r"""
   ██████╗ ██╗   ██╗██╗    ██╗    ██╗ █████╗ ██████╗ ██╗  ██╗
   ██╔══██╗██║   ██║██║    ██║    ██║██╔══██╗██╔══██╗██║ ██╔╝
   ██████╔╝██║   ██║██║    ██║ █╗ ██║███████║██████╔╝█████╔╝
   ██╔══██╗██║   ██║██║    ██║███╗██║██╔══██║██╔══██╗██╔═██╗
   ██████╔╝╚██████╔╝███████╗╚███╔███╔╝██║  ██║██║  ██║██║  ██╗
   ╚═════╝  ╚═════╝ ╚══════╝ ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
   {LINE}
   v{version}   ·   {tagline}
"""


def render_banner(
    *,
    version: str,
    tagline: str = "Silent. Patient. Inevitable.",
    egress_ip: str = "(not verified)",
    sandbox_id: str = "(not started)",
    scope_summary: str = "(not loaded)",
    budget: str = "$0.00",
    profile: str = "normal",
    model: str = "claude-sonnet-4-6 (cached)",
    vault_path: str = "(not selected)",
) -> None:
    """Print the startup banner with status lines. Idempotent — call once."""
    console = Console()
    art = (
        LOGO.replace("{LINE}", "[medium_purple]━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━[/medium_purple]")
        .replace("{version}", version)
        .replace("{tagline}", f"[medium_purple]{tagline}[/medium_purple]")
    )
    console.print(f"[medium_purple]{art}[/medium_purple]")
    console.print(f"   [green][+][/green] Egress verified    : {egress_ip}")
    console.print(f"   [green][+][/green] Sandbox up         : {sandbox_id}")
    console.print(f"   [green][+][/green] Scope loaded       : {scope_summary}")
    console.print(f"   [yellow][$][/yellow] Budget cap         : {budget}   |  spent: $0.00")
    console.print(f"   [medium_purple][*][/medium_purple] Profile            : {profile}")
    console.print(f"   [medium_purple][*][/medium_purple] Model              : {model}")
    console.print(f"   [medium_purple][*][/medium_purple] Vault              : {vault_path}")
    console.print()
    console.print(Text("━" * 56, style="medium_purple"))
    console.print(
        Text("   AUTHORIZED ENGAGEMENT — see scope.yaml § authorization", style="medium_purple bold")
    )
    console.print(Text("━" * 56, style="medium_purple"))
    console.print()
