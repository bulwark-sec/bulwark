"""Smoke test: _seed_sandbox_assets uploads both common.txt and rockyou-mini.txt."""
from unittest.mock import MagicMock

from hellhound.engagement import _seed_sandbox_assets


def test_seed_uploads_common_wordlist() -> None:
    sandbox = MagicMock()
    _seed_sandbox_assets(sandbox)
    uploaded_paths = [call.args[0] for call in sandbox.upload_text.call_args_list]
    assert "/tmp/hellhound/wordlists/common.txt" in uploaded_paths


def test_seed_uploads_rockyou_mini_wordlist() -> None:
    sandbox = MagicMock()
    _seed_sandbox_assets(sandbox)
    uploaded_paths = [call.args[0] for call in sandbox.upload_text.call_args_list]
    assert "/tmp/hellhound/wordlists/rockyou-mini.txt" in uploaded_paths


def test_seed_rockyou_mini_content_nonempty() -> None:
    sandbox = MagicMock()
    _seed_sandbox_assets(sandbox)
    rockyou_call = next(
        c for c in sandbox.upload_text.call_args_list
        if c.args[0] == "/tmp/hellhound/wordlists/rockyou-mini.txt"
    )
    content: str = rockyou_call.args[1]
    assert len(content) > 1000
    assert "password" in content.lower()
