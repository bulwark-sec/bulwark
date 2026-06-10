"""v3.10 Layer 1 pulse suffix — ambient vault awareness in tool results."""
import datetime
from pathlib import Path

from hellhound.agent.loop import _build_pulse_suffix
from hellhound.vault.schema import (
    Credential,
    Finding,
    Host,
    HttpRequestEvidence,
    Service,
    TriedNote,
)
from hellhound.vault.store import Vault


def _host(vault: Vault, ip: str = "10.10.10.5") -> None:
    vault.write_note(
        f"hosts/{ip}.md",
        Host(hostname=ip, ip=ip, alive=True, tech_stack=["nginx"]),
        "",
    )


def _service(vault: Vault, port: int, name: str = "http") -> None:
    vault.write_note(
        f"services/{port}-{name}.md",
        Service(host="10.10.10.5", port=port, service=name),
        "",
    )


def _finding(
    vault: Vault, id: str, cvss: float, title: str,
    host: str = "10.10.10.5", port: int = 80,
) -> None:
    f = Finding(
        id=id, title=title, host=host, port=port, cvss=cvss, status="confirmed",
        evidence=[HttpRequestEvidence(method="GET", url=f"http://{host}:{port}/")],
    )
    vault.write_note(f"findings/{id}-{title.lower().replace(' ', '-')}.md", f, "")


def _cred(
    vault: Vault, user: str, password: str,
    port: int = 80, service: str = "http",
) -> None:
    c = Credential(host="10.10.10.5", service=service, port=port, username=user, password=password)
    vault.write_note(f"creds/{service}-{user}.md", c, "")


def _tried(vault: Vault, intent: str, target: str) -> None:
    note = TriedNote(
        target=target, intent=intent, status="failed",
        last_attempt=datetime.datetime.now(datetime.UTC), attempts=1,
    )
    vault.write_note(f"notes/tried/{intent}_{target}.md", note, "tried.")


def test_pulse_omitted_when_vault_empty(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    assert _build_pulse_suffix(vault) == ""


def test_pulse_includes_counts(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _service(vault, 80)
    _finding(vault, "F-001", 9.8, "default-creds")
    line = _build_pulse_suffix(vault)
    assert line.startswith("[vault: ")
    assert "H=1" in line
    assert "S=1" in line
    assert "F=1" in line


def test_pulse_omits_zero_counts(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    line = _build_pulse_suffix(vault)
    assert "H=1" in line
    assert "C=" not in line
    assert "F=" not in line


def test_pulse_top_findings_ordered_by_cvss_desc(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 5.3, "low-sev")
    _finding(vault, "F-002", 9.8, "default-creds")
    _finding(vault, "F-003", 7.5, "mid-sev")
    line = _build_pulse_suffix(vault)
    pos_002 = line.index("F-002")
    pos_003 = line.index("F-003")
    pos_001 = line.index("F-001")
    assert pos_002 < pos_003 < pos_001


def test_pulse_caps_top_findings_at_3(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    for i, cvss in enumerate([9.8, 9.5, 9.0, 8.5, 8.0], start=1):
        _finding(vault, f"F-{i:03d}", cvss, f"finding-{i}")
    line = _build_pulse_suffix(vault)
    assert line.count("F-") == 3


def test_pulse_includes_cred_hint_when_host_port_matches(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 9.8, "default-creds", port=80)
    _cred(vault, user="admin", password="admin", port=80)
    line = _build_pulse_suffix(vault)
    assert "(admin:admin)" in line


def test_pulse_no_cred_hint_when_no_match(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _finding(vault, "F-001", 9.8, "ldap-anon", port=389)
    _cred(vault, user="admin", password="admin", port=80)
    line = _build_pulse_suffix(vault)
    assert "(admin:admin)" not in line
    assert "F-001" in line


def test_pulse_truncates_long_titles(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    long_title = "a" * 50
    _finding(vault, "F-001", 9.8, long_title)
    line = _build_pulse_suffix(vault)
    # 21+ consecutive 'a' would only happen if title is NOT truncated to 20.
    assert "a" * 21 not in line


def test_pulse_total_line_capped_at_250_chars(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    for i in range(5):
        _finding(vault, f"F-{i+1:03d}", 9.0 - i * 0.1, f"finding-{i}")
    line = _build_pulse_suffix(vault)
    assert len(line) <= 250


def test_pulse_includes_t_count_for_tried(tmp_vault: Path) -> None:
    vault = Vault(tmp_vault)
    _host(vault)
    _tried(vault, "ldapsearch_user_enum", "10.10.10.5")
    line = _build_pulse_suffix(vault)
    assert "T=1" in line
