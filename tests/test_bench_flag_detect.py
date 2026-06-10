"""Tests for flag_detect.scan_vault_for_flags."""
from pathlib import Path

from hellhound.bench.flag_detect import FlagCandidate, scan_vault_for_flags
from hellhound.vault import Vault


def _seed(vault: Vault, rel: str, body: str) -> None:
    """Write a raw .md file (without frontmatter) so the scanner has content."""
    (vault.root / rel).parent.mkdir(parents=True, exist_ok=True)
    (vault.root / rel).write_text(body)


def test_scan_finds_high_confidence_flag_near_user_txt(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    _seed(vault, "findings/F-001.md",
          "# Foothold\n\nFound /home/svc/user.txt with content:\n"
          "abc123def4567890abc123def4567890\n")
    cands = scan_vault_for_flags(vault)
    assert len(cands) == 1
    assert cands[0].value == "abc123def4567890abc123def4567890"
    assert cands[0].confidence == "high"
    assert "user.txt" in cands[0].surrounding_context.lower()


def test_scan_finds_high_confidence_for_root_txt(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    _seed(vault, "notes/post-ex.md",
          "Dumped root.txt: 11111111222222223333333344444444")
    cands = scan_vault_for_flags(vault)
    assert any(c.confidence == "high" and c.value.startswith("1111") for c in cands)


def test_scan_low_confidence_when_no_flag_path_mentioned(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    _seed(vault, "notes/random.md", "deadbeef00112233deadbeef00112233 is a hash")
    cands = scan_vault_for_flags(vault)
    assert len(cands) == 1
    assert cands[0].confidence == "low"


def test_scan_rejects_ntlm_hash_between_colons(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    _seed(vault, "creds/admin.md",
          "Administrator:500:aad3b435b51404eeaad3b435b51404ee:"
          "31d6cfe0d16ae931b73c59d7e0c089c0:::")
    cands = scan_vault_for_flags(vault)
    # The two NT/LM hashes are sandwiched between : ; not flag candidates
    assert cands == []


def test_scan_empty_vault_returns_empty(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    assert scan_vault_for_flags(vault) == []


def test_scan_deduplicates_same_hex(tmp_path: Path) -> None:
    vault = Vault(tmp_path)
    _seed(vault, "findings/A.md", "user.txt = cafe123456cafe123456cafe123456ab")
    _seed(vault, "notes/B.md", "Saw cafe123456cafe123456cafe123456ab again")
    cands = scan_vault_for_flags(vault)
    # Same value reported once; the highest-confidence occurrence wins
    assert len(cands) == 1
    assert cands[0].value == "cafe123456cafe123456cafe123456ab"
    assert cands[0].confidence == "high"


def test_flag_candidate_dataclass_fields() -> None:
    fc = FlagCandidate(
        value="a" * 32, source_note="findings/F-001.md",
        confidence="high", surrounding_context="...user.txt..."
    )
    assert fc.value == "a" * 32
    assert fc.source_note == "findings/F-001.md"
    assert fc.confidence == "high"
