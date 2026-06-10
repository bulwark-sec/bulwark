"""Unit tests for the cloud_bucket_hunt engine-step (R5, OSINT)."""
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import hellhound.agent.engine_steps.cloud_bucket_hunt as mod
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps.cloud_bucket_hunt import (
    bucket_candidates,
    bucket_urls,
    classify_bucket,
    step_cloud_bucket_hunt,
)
from hellhound.vault import Vault

LISTING = '<?xml version="1.0"?><ListBucketResult><Contents><Key>backup.sql</Key></Contents></ListBucketResult>'
DENIED = "<Error><Code>AccessDenied</Code></Error>"


# ---------- pure helpers ----------

def test_bucket_candidates_derive_from_domain() -> None:
    cands = bucket_candidates("acme.com")
    assert "acme" in cands
    assert "acme-backup" in cands
    assert "acme-com" in cands  # dotted → hyphen variant
    assert len(cands) <= 40


def test_bucket_urls_cover_three_providers() -> None:
    providers = {p for p, _u in bucket_urls("acme-backup")}
    assert providers == {"s3", "gcs", "azure"}


def test_classify_bucket() -> None:
    assert classify_bucket(200, LISTING) == "listable"
    assert classify_bucket(403, DENIED) == "exists"
    assert classify_bucket(404, "<Error><Code>NoSuchBucket</Code></Error>") is None
    assert classify_bucket(None, "") is None


# ---------- the cascade (real vault, monkeypatched probe) ----------

def _ctx(tmp_path: Path) -> tuple[StepContext, Vault]:
    vroot = tmp_path / "eng" / "vault"
    for s in ("hosts", "services", "findings", "creds", "notes"):
        (vroot / s).mkdir(parents=True, exist_ok=True)
    vault = Vault(vroot)
    ctx = StepContext(
        sandbox=MagicMock(), vault=vault, scope=MagicMock(), audit=MagicMock(),
        args={"target": "acme.com"}, timeout_s=180,
    )
    return ctx, vault


def test_step_writes_finding_for_listable_bucket(tmp_path: Path, monkeypatch: Any) -> None:
    def fake_probe(url: str, **kw: Any) -> tuple[int | None, str]:
        # one specific bucket is public + listable, everything else 404
        if url.startswith("https://acme-backup.s3.amazonaws.com"):
            return 200, LISTING
        return 404, "<Error><Code>NoSuchBucket</Code></Error>"
    monkeypatch.setattr(mod, "probe_bucket_http", fake_probe)

    ctx, vault = _ctx(tmp_path)
    result = step_cloud_bucket_hunt(ctx)

    assert result.passed is True
    assert result.finding_id is not None
    findings = list((vault.root / "findings").glob("*public-bucket*.md"))
    assert findings, "expected a public-bucket finding"
    assert "acme-backup" in findings[0].read_text()
    assert (vault.root / "notes" / "cloud-buckets-acme.com.md").exists()
    assert "public" in (result.next_hint or "").lower()


def test_step_notes_private_bucket_without_finding(tmp_path: Path, monkeypatch: Any) -> None:
    def fake_probe(url: str, **kw: Any) -> tuple[int | None, str]:
        if url.startswith("https://acme.s3.amazonaws.com"):
            return 403, DENIED
        return 404, "NoSuchBucket"
    monkeypatch.setattr(mod, "probe_bucket_http", fake_probe)

    ctx, vault = _ctx(tmp_path)
    result = step_cloud_bucket_hunt(ctx)
    assert result.passed is True
    assert result.finding_id is None  # private bucket → no finding
    assert not list((vault.root / "findings").glob("*.md"))
    assert (vault.root / "notes" / "cloud-buckets-acme.com.md").exists()


def test_step_returns_failed_when_nothing_found(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(mod, "probe_bucket_http", lambda url, **kw: (404, "NoSuchBucket"))
    ctx, vault = _ctx(tmp_path)
    result = step_cloud_bucket_hunt(ctx)
    assert result.passed is False
    assert not list((vault.root / "findings").glob("*.md"))


def test_step_is_registered() -> None:
    import hellhound.agent.engine_steps as es
    assert "cloud_bucket_hunt" in es._REGISTRY
