"""Tests for scope.yaml loading and validation."""
import hashlib
import re
from pathlib import Path
from typing import Any

import pytest

from hellhound.config import ScopeConfig, compute_pdf_sha256, load_scope

FIXTURES = Path(__file__).parent / "fixtures"


def test_load_valid_scope() -> None:
    cfg: ScopeConfig = load_scope(FIXTURES / "scope_valid.yaml")
    assert cfg.engagement.client == "acme"
    assert "acme.com" in cfg.scope.domains
    assert "*.acme.com" in cfg.scope.domains
    assert "203.0.113.0/24" in cfg.scope.ips
    assert cfg.egress.provider == "mullvad"
    assert cfg.egress.expected_ip == "185.213.155.74"
    assert cfg.budget_usd == 10.0
    assert cfg.stealth_profile == "normal"


def test_load_invalid_scope_raises() -> None:
    with pytest.raises(ValueError, match="authorization"):
        load_scope(FIXTURES / "scope_invalid.yaml")


def test_unknown_stealth_profile_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text(
        FIXTURES.joinpath("scope_valid.yaml").read_text().replace(
            "stealth_profile: normal", "stealth_profile: galaxybrain"
        )
    )
    with pytest.raises(ValueError, match="stealth_profile"):
        load_scope(bad)


def test_compute_pdf_sha256_returns_prefixed_lowercase_hex(tmp_path: Path) -> None:
    pdf = tmp_path / "auth.pdf"
    pdf.write_bytes(b"PDF content")
    expected = "sha256:" + hashlib.sha256(b"PDF content").hexdigest()
    assert compute_pdf_sha256(pdf) == expected


def test_compute_pdf_sha256_matches_authorization_field_pattern(tmp_path: Path) -> None:
    """The hash this helper returns must satisfy Authorization.hash regex."""
    pdf = tmp_path / "auth.pdf"
    pdf.write_bytes(b"x" * 1024)
    digest = compute_pdf_sha256(pdf)
    assert re.match(r"^sha256:[a-f0-9]{64}$", digest)


def test_compute_pdf_sha256_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        compute_pdf_sha256(tmp_path / "nope.pdf")


def test_compute_pdf_sha256_streams_large_file(tmp_path: Path) -> None:
    """Reads in chunks so it doesn't OOM on big PDFs."""
    pdf = tmp_path / "big.pdf"
    payload = b"a" * (1024 * 1024)  # 1 MiB
    pdf.write_bytes(payload)
    expected = "sha256:" + hashlib.sha256(payload).hexdigest()
    assert compute_pdf_sha256(pdf) == expected


def test_compute_pdf_sha256_propagates_permission_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Task 6's ask_auth_pdf catches PermissionError from this helper to
    re-prompt — verify it propagates rather than getting swallowed by a
    broad OSError catch.

    Uses monkeypatch on Path.open instead of chmod(0o000) to keep the
    test platform-independent (Windows / root user / WSL filesystem
    permissions all behave differently).
    """
    pdf = tmp_path / "locked.pdf"
    pdf.write_bytes(b"PDF content")

    real_open = Path.open

    def open_raising_permission(self: Path, *args: Any, **kwargs: Any) -> Any:
        if self == pdf:
            raise PermissionError("simulated read denied")
        return real_open(self, *args, **kwargs)

    monkeypatch.setattr(Path, "open", open_raising_permission)
    with pytest.raises(PermissionError, match="simulated read denied"):
        compute_pdf_sha256(pdf)
