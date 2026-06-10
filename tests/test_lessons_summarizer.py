"""Tests for the engagement → draft-lessons.md summarizer."""
from pathlib import Path
from unittest.mock import MagicMock

from hellhound.lessons.summarizer import (
    DRAFT_FILENAME,
    summarize_engagement_to_draft,
)
from hellhound.llm import Response, TextBlock, Usage
from hellhound.vault import Vault
from hellhound.vault.schema import (
    Finding,
    Host,
    ObservationEvidence,
)


def _populate_vault(vault: Vault, *, finding_count: int = 1) -> None:
    """Seed a Host + N confirmed Findings."""
    host = Host(hostname="testbox", ip="1.2.3.4", alive=True,
                tech_stack=["Jetty", "pac4j-jwt 6.0.3"])
    vault.write_note("hosts/1.2.3.4.md", host, "# host\n")
    for i in range(1, finding_count + 1):
        f = Finding(
            id=f"F-{i:03d}", title=f"finding {i}",
            host="1.2.3.4", port=8080, cvss=8.0,
            cwe="CWE-345",
            cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            status="confirmed",
            evidence=[ObservationEvidence(text=f"evidence {i}")],
        )
        vault.write_note(f"findings/F-{i:03d}.md", f, f"# F-{i}\n")


def test_returns_none_when_no_confirmed_findings(tmp_path: Path) -> None:
    """No confirmed findings → no draft (don't pollute the engagement dir)."""
    eng_root = tmp_path / "eng-empty"
    vault_dir = eng_root / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_dir / sub).mkdir(parents=True)
    vault = Vault(vault_dir)
    fake_llm = MagicMock()
    out = summarize_engagement_to_draft(eng_root=eng_root, vault=vault, llm=fake_llm)
    assert out is None
    fake_llm.complete.assert_not_called()


def test_writes_draft_with_yaml_blocks_when_findings_exist(tmp_path: Path) -> None:
    """A vault with at least 1 confirmed finding produces a draft-lessons.md."""
    eng_root = tmp_path / "eng-1"
    vault_dir = eng_root / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_dir / sub).mkdir(parents=True)
    vault = Vault(vault_dir)
    _populate_vault(vault, finding_count=2)

    fake_llm = MagicMock()
    fake_text = (
        "# Draft lessons — review before committing\n\n"
        "```yaml\n"
        "id: L-DRAFT-1\n"
        "signature:\n"
        "  tech_stack:\n"
        "    - Jetty\n"
        "    - pac4j-jwt 6.0.3\n"
        "  ports: [8080]\n"
        "  outcome: root\n"
        "key_steps:\n"
        "  - JWT-alg-none\n"
        "```\n\n"
        "JWT bypass led to root.\n"
    )
    fake_llm.complete.return_value = Response(
        content=[TextBlock(text=fake_text)],
        stop_reason="end_turn",
        usage=Usage(),
    )

    out = summarize_engagement_to_draft(eng_root=eng_root, vault=vault, llm=fake_llm)
    assert out is not None
    assert out.name == DRAFT_FILENAME
    text = out.read_text()
    assert "L-DRAFT-1" in text
    assert "Jetty" in text
    fake_llm.complete.assert_called_once()


def test_returns_none_on_llm_failure(tmp_path: Path) -> None:
    """LLM raises → summarizer returns None, no partial draft, no propagation."""
    eng_root = tmp_path / "eng-2"
    vault_dir = eng_root / "vault"
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        (vault_dir / sub).mkdir(parents=True)
    vault = Vault(vault_dir)
    _populate_vault(vault, finding_count=1)

    fake_llm = MagicMock()
    fake_llm.complete.side_effect = RuntimeError("simulated quota exhaustion")
    out = summarize_engagement_to_draft(eng_root=eng_root, vault=vault, llm=fake_llm)
    assert out is None
    assert not (eng_root / DRAFT_FILENAME).exists()


def test_draft_filename_constant() -> None:
    assert DRAFT_FILENAME == "draft-lessons.md"
