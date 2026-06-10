"""v3.10 Layer 2 tool enrichment — vault context header per tool call."""
import datetime
from pathlib import Path

from hellhound.agent.tools import inject_vault_context
from hellhound.vault.schema import (
    Credential,
    Finding,
    Host,
    HttpRequestEvidence,
    TriedNote,
)
from hellhound.vault.store import Vault


def _host(vault: Vault, ip: str = "10.10.10.5") -> None:
    vault.write_note(
        f"hosts/{ip}.md",
        Host(hostname=ip, ip=ip, alive=True, tech_stack=[]),
        "",
    )


def _cred(
    vault: Vault, user: str, password: str, host: str = "10.10.10.5",
    port: int = 80, service: str = "http",
) -> None:
    c = Credential(host=host, service=service, port=port, username=user, password=password)
    vault.write_note(f"creds/{service}-{user}.md", c, "")


def _finding(
    vault: Vault, id: str, cvss: float, title: str,
    host: str = "10.10.10.5", port: int = 80, cwe: str | None = None,
) -> None:
    f = Finding(
        id=id, title=title, host=host, port=port, cvss=cvss, status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url=f"http://{host}:{port}/")],
        cwe=cwe,
    )
    vault.write_note(f"findings/{id}-{title.lower().replace(' ', '-')}.md", f, "")


def _tried(vault: Vault, intent: str, target: str) -> None:
    note = TriedNote(
        target=target, intent=intent, status="failed",
        last_attempt=datetime.datetime.now(datetime.UTC), attempts=2,
    )
    vault.write_note(
        f"notes/tried/{intent}_{target}.md", note,
        "Tried at step 82 (ldapsearch ...) → access denied.",
    )


def test_enrichment_returns_none_for_unknown_tool(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    assert inject_vault_context("write_note", {}, vault) is None
    assert inject_vault_context("vault_summary", {}, vault) is None


def test_enrichment_for_hydra_lists_creds_on_same_host(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _cred(vault, "admin", "admin", port=445, service="smb")
    out = inject_vault_context(
        "hydra_brute",
        {"target": "10.10.10.5", "service": "smb"},
        vault,
    )
    assert out is not None
    assert "[VAULT CONTEXT for hydra_brute target=10.10.10.5]" in out
    assert "admin:admin" in out
    assert "smb" in out


def test_enrichment_for_hydra_lists_findings_on_same_host(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 5.3, "LDAP anon bind", port=389)
    _finding(vault, "F-002", 5.3, "IIS shortname", port=8530)
    out = inject_vault_context(
        "hydra_brute",
        {"target": "10.10.10.5", "service": "smb"},
        vault,
    )
    assert out is not None
    assert "F-001" in out
    assert "F-002" in out
    assert "@ 389" in out
    assert "@ 8530" in out


def test_enrichment_for_hydra_lists_tried_failures_on_target(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _tried(vault, "ldapsearch_user_enum", "10.10.10.5")
    out = inject_vault_context(
        "hydra_brute",
        {"target": "10.10.10.5", "service": "smb"},
        vault,
    )
    assert out is not None
    assert "Prior tried" in out
    assert "ldapsearch_user_enum" in out


def test_enrichment_for_hydra_unknown_target_short_header(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    out = inject_vault_context(
        "hydra_brute",
        {"target": "192.168.1.1", "service": "ssh"},
        vault,
    )
    assert out is not None
    assert "Creds for this host: 0" in out
    assert "Findings on this host: 0" in out


def test_enrichment_for_http_includes_findings_for_host_port(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 9.8, "default-creds", port=8080)
    _finding(vault, "F-002", 7.5, "other-port", port=8081)
    out = inject_vault_context(
        "http",
        {"url": "http://10.10.10.5:8080/admin"},
        vault,
    )
    assert out is not None
    assert "F-001" in out
    # Different port (8081) must NOT appear when http target has port=8080
    assert "F-002" not in out


def test_enrichment_for_login_uses_url_host(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _cred(vault, "admin", "admin", port=443, service="https")
    out = inject_vault_context(
        "login",
        {"url": "https://10.10.10.5/login"},
        vault,
    )
    assert out is not None
    assert "admin:admin" in out


def test_enrichment_for_recon_lists_prior_recon_tried_entries(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _tried(vault, "ldapsearch_user_enum", "10.10.10.5")
    out = inject_vault_context(
        "recon",
        {"target": "10.10.10.5", "intent": "port_scan"},
        vault,
    )
    assert out is not None
    assert "ldapsearch_user_enum" in out


def test_enrichment_for_dir_brute_lists_all_findings_on_host_port(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 9.0, "LFI in include param", cwe="CWE-22", port=80)
    _finding(vault, "F-002", 5.3, "X-Frame missing", cwe="CWE-1021", port=80)
    out = inject_vault_context(
        "dir_brute",
        {"url": "http://10.10.10.5/"},
        vault,
    )
    assert out is not None
    # dir_brute shows ALL findings on host:port (no CWE filtering in v3.10).
    assert "F-001" in out
    assert "F-002" in out


def test_enrichment_for_execute_extracts_target_from_cmd(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _cred(vault, "svc", "S3cret", port=445, service="smb")
    out = inject_vault_context(
        "execute",
        {"cmd": "smbclient -N //10.10.10.5/C$ -c ls"},
        vault,
    )
    assert out is not None
    assert "svc:S3cret" in out


def test_enrichment_for_execute_no_target_returns_none(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    out = inject_vault_context(
        "execute",
        {"cmd": "echo hello world"},
        vault,
    )
    assert out is None
