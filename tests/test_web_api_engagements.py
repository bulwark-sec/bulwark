"""POST /api/engagements: dict-of-form-answers -> validated ScopeConfig."""

from fastapi.testclient import TestClient

from hellhound.web.api.app import create_app

_SHA256 = "sha256:" + "a" * 64


def _valid_payload() -> dict[str, object]:
    return {
        "target": "10.10.10.42",
        "auth_pdf": "/tmp/fake.pdf",
        "auth_pdf_sha256": _SHA256,
        "expected_ip": "203.0.113.1",
        "budget": 5.0,
        "stealth_profile": "stealth",
    }


def test_post_engagements_validates_and_returns_canonical_scope() -> None:
    client = TestClient(create_app())
    resp = client.post("/api/engagements", json=_valid_payload())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["scope"]["ips"] == ["10.10.10.42/32"]
    assert body["scope"]["domains"] == []
    assert body["engagement"]["client"] == "10-10-10-42"
    assert body["budget_usd"] == 5.0
    assert body["stealth_profile"] == "stealth"


def test_post_engagements_routes_domain_to_scope_domains() -> None:
    client = TestClient(create_app())
    payload = _valid_payload()
    payload["target"] = "juice-shop.htb"
    resp = client.post("/api/engagements", json=payload)
    assert resp.status_code == 200
    body = resp.json()
    assert body["scope"]["domains"] == ["juice-shop.htb"]
    assert body["scope"]["ips"] == []


def test_post_engagements_rejects_negative_budget() -> None:
    client = TestClient(create_app())
    payload = _valid_payload()
    payload["budget"] = -1.0
    resp = client.post("/api/engagements", json=payload)
    assert resp.status_code == 422
    body = resp.json()
    assert "errors" in body
    assert any("budget" in err["loc"][-1] for err in body["errors"])


def test_post_engagements_rejects_missing_target() -> None:
    client = TestClient(create_app())
    payload = _valid_payload()
    del payload["target"]
    resp = client.post("/api/engagements", json=payload)
    assert resp.status_code == 422


def test_post_engagements_rejects_invalid_auth_hash() -> None:
    client = TestClient(create_app())
    payload = _valid_payload()
    payload["auth_pdf_sha256"] = "not-a-hash"
    resp = client.post("/api/engagements", json=payload)
    assert resp.status_code == 422


def test_post_engagements_rejects_unknown_stealth_profile() -> None:
    client = TestClient(create_app())
    payload = _valid_payload()
    payload["stealth_profile"] = "ninja"
    resp = client.post("/api/engagements", json=payload)
    assert resp.status_code == 422
