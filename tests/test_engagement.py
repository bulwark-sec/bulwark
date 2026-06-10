"""Tests for hellhound.engagement — engagement build helpers."""
import json
from datetime import date
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from hellhound.config import (
    Authorization,
    Egress,
    Engagement,
    Scope,
    ScopeConfig,
)
from hellhound.engagement import (
    EngagementBundle,
    EngagementSetupError,
    build_bootstrap_message,
    build_engagement,
    default_model_for_provider,
    default_thinking_for_provider,
    detect_providers_in_env,
    env_var_for_provider,
)
from hellhound.guards.egress import EgressDrift


def _make_cfg(client: str = "test", **scope_overrides: Any) -> ScopeConfig:
    return ScopeConfig(
        engagement=Engagement(client=client, date=date(2026, 5, 6)),
        authorization=Authorization(
            hash="sha256:" + "0" * 64, signed_pdf="./auth.pdf"
        ),
        scope=Scope(domains=["example.com"], ips=[], excluded=[]),
        egress=Egress(provider="host-direct", expected_ip="88.125.162.25"),
        budget_usd=5.0,
        stealth_profile="normal",
        **scope_overrides,
    )


@pytest.fixture(autouse=True)
def _docker_ok(monkeypatch: pytest.MonkeyPatch) -> None:
    """build_engagement now runs a Docker preflight before egress/sandbox.

    Unit tests mock the sandbox but must not depend on a real Docker daemon,
    so default the preflight to OK. Tests exercising the docker-down path
    override this explicitly.
    """
    from hellhound.sandbox.docker_sandbox import DockerStatus

    monkeypatch.setattr(
        "hellhound.engagement.docker_status",
        lambda: DockerStatus(ok=True, reason=""),
    )


# --- helpers ------------------------------------------------------------


def test_env_var_for_provider_known() -> None:
    assert env_var_for_provider("claude") == "ANTHROPIC_API_KEY"
    assert env_var_for_provider("kimi") == "KIMI_API_KEY"
    assert env_var_for_provider("kimi-code") == "KIMI_API_KEY"
    assert env_var_for_provider("deepseek") == "DEEPSEEK_API_KEY"
    assert env_var_for_provider("glm") == "GLM_API_KEY"


def test_env_var_for_provider_unknown_raises_keyerror() -> None:
    with pytest.raises(KeyError):
        env_var_for_provider("openai")


def test_default_model_for_provider() -> None:
    assert default_model_for_provider("claude") == "claude-sonnet-4-6"
    # Kimi providers should have a non-empty default
    assert default_model_for_provider("kimi-code")


def test_default_thinking_for_provider() -> None:
    # Claude was previously "adaptive" by default but the request shape
    # the SDK sends (`{type: adaptive}`) is rejected by some model SKUs
    # — opt-in is safer. Operators who want thinking pass it explicitly.
    assert default_thinking_for_provider("claude") == "off"
    assert default_thinking_for_provider("claude-code") == "off"
    assert default_thinking_for_provider("kimi-code") == "adaptive"
    assert default_thinking_for_provider("kimi") == "adaptive"
    # DeepSeek V4 defaults thinking-ON server-side; matching its intent.
    assert default_thinking_for_provider("deepseek") == "adaptive"
    assert default_thinking_for_provider("glm") == "off"


# --- detect_providers_in_env -------------------------------------------


def test_detect_providers_anthropic_only(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.delenv("KIMI_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("GLM_API_KEY", raising=False)
    assert detect_providers_in_env() == ["claude"]


def test_detect_providers_kimi_yields_two_variants(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("KIMI_API_KEY", "sk-test")
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("GLM_API_KEY", raising=False)
    assert detect_providers_in_env() == ["kimi", "kimi-code"]


def test_detect_providers_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    for key in ("ANTHROPIC_API_KEY", "KIMI_API_KEY", "DEEPSEEK_API_KEY", "GLM_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    assert detect_providers_in_env() == []


# --- build_engagement: validation --------------------------------------


def test_build_engagement_empty_api_key_raises_setup_error(tmp_path: Path) -> None:
    with pytest.raises(EngagementSetupError) as exc_info:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="",
        )
    assert "ANTHROPIC_API_KEY" in str(exc_info.value)


def test_build_engagement_claude_code_skips_api_key_check(
    tmp_path: Path,
) -> None:
    """claude-code authenticates via OAuth from ~/.claude/.credentials.json,
    NOT via an API key. The pre-flight 'api_key required' guard MUST NOT
    fire on this provider — otherwise the subscription path is unreachable
    even when the user has logged in via `claude /login`.

    The call still fails later (sandbox start needs Docker etc.) but the
    failure must NOT be 'API key required' — that was the user-reported
    regression after the claude-code provider shipped."""
    from contextlib import suppress
    raised = None
    with suppress(Exception) as _e:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude-code",
            api_key="",
        )
        raised = None
    # Whatever happens DOWNSTREAM (Docker not available in tests etc.), it
    # must not be the api_key-required EngagementSetupError.
    try:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude-code",
            api_key="",
        )
    except EngagementSetupError as exc:
        raised = exc
    except Exception:
        # Docker / sandbox / etc — fine; we only care api_key check passed.
        raised = None
    if raised is not None:
        assert "ANTHROPIC_API_KEY" not in str(raised)
        assert "api_key" not in str(raised).lower() or "claude /login" in str(raised)


# --- build_engagement: Docker preflight --------------------------------


def test_build_engagement_raises_when_docker_unavailable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If Docker isn't reachable, build_engagement fails fast with the
    preflight's actionable message — before touching egress or the sandbox."""
    from hellhound.sandbox.docker_sandbox import DockerStatus

    monkeypatch.setattr(
        "hellhound.engagement.docker_status",
        lambda: DockerStatus(ok=False, reason="docker daemon is not running — start Docker Desktop and retry"),
    )
    # Egress / sandbox must NOT be reached — prove it by making them explode
    # if called. The preflight should short-circuit before them.
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify",
        lambda self: pytest.fail("egress check ran despite Docker being down"),
    )

    with pytest.raises(EngagementSetupError) as exc_info:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="sk-ant-test",
        )
    assert "docker" in str(exc_info.value).lower()


# --- build_engagement: vault dir creation ------------------------------


def test_build_engagement_creates_vault_subdirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    fake_sandbox.stop.return_value = None
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify",
        lambda self: "88.125.162.25",
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "88.125.162.25",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )

    bundle = build_engagement(
        _make_cfg("juiceshop"),
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
    )

    eng_root = tmp_path / "2026-05-06-juiceshop"
    assert eng_root.is_dir()
    for sub in ("hosts", "services", "findings", "creds", "notes"):
        assert (eng_root / "vault" / sub).is_dir()
    assert (eng_root / "vault" / "INDEX.md").is_file()
    # Bundle returned with the expected paths
    assert bundle.eng_root == eng_root
    assert bundle.vault_dir == eng_root / "vault"
    assert bundle.audit_path == eng_root / "audit.jsonl"


# --- build_engagement: postex integrity (WSL /mnt/c FS glitch) ---------


def _build_with_mocks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, client: str
) -> EngagementBundle:
    """Run build_engagement with the sandbox/egress/LLM fully mocked."""
    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    fake_sandbox.stop.return_value = None
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "88.125.162.25"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "88.125.162.25",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )
    return build_engagement(
        _make_cfg(client),
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
    )


def test_build_engagement_alerts_on_postex_integrity_glitch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """payload_gen.py vanished (the WSL /mnt/c glitch): boot must NOT crash, it
    emits a loud postex.integrity_warning audit event and proceeds (recon/enum
    are unaffected)."""
    monkeypatch.setattr(
        "hellhound.engagement.check_postex_integrity",
        lambda: "payload_gen missing — restore with `git restore ...`",
    )

    bundle = _build_with_mocks(tmp_path, monkeypatch, "glitch")

    events = [
        json.loads(line)
        for line in bundle.audit_path.read_text().splitlines()
        if line.strip()
    ]
    warnings = [e for e in events if e.get("event") == "postex.integrity_warning"]
    assert len(warnings) == 1
    assert "git restore" in warnings[0]["detail"]


def test_build_engagement_no_alert_when_postex_healthy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A clean checkout boots with no integrity warning in the audit log."""
    monkeypatch.setattr("hellhound.engagement.check_postex_integrity", lambda: None)

    bundle = _build_with_mocks(tmp_path, monkeypatch, "healthy")

    # AuditLog creates the file lazily on first append; a healthy boot writes
    # nothing here, so a missing file is itself proof of "no warning emitted".
    audit_text = (
        bundle.audit_path.read_text() if bundle.audit_path.exists() else ""
    )
    events = [json.loads(line) for line in audit_text.splitlines() if line.strip()]
    assert not any(e.get("event") == "postex.integrity_warning" for e in events)


# --- build_engagement: image pull progress -----------------------------


def test_build_engagement_forwards_image_pull_cb_to_ensure_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The 2.2 GB image pull must surface progress: build_engagement forwards
    the operator-supplied callback to Sandbox.ensure_image so the web UI can
    render a download bar before the container starts."""
    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "1.2.3.4"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "1.2.3.4",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )

    def cb(_event: dict[str, Any]) -> None:
        return None

    build_engagement(
        _make_cfg(),
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
        image_pull_cb=cb,
    )
    fake_sandbox.ensure_image.assert_called_once_with(on_progress=cb)


# --- build_engagement: VPN sidecar -------------------------------------


def test_build_engagement_starts_vpn_sidecar_and_shares_netns(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With cfg.vpn_config set, build_engagement starts a VpnSidecar, waits for
    the tunnel, and runs the sandbox in the sidecar's netns (attached for
    teardown)."""
    fake_sidecar = MagicMock()
    fake_sidecar.name = "hellhound-vpn-test"
    monkeypatch.setattr(
        "hellhound.engagement.VpnSidecar", lambda *a, **k: fake_sidecar
    )
    fake_sandbox = MagicMock()
    captured: dict[str, Any] = {}

    def _default(cls: Any, netns_container: str | None = None) -> Any:
        captured["netns"] = netns_container
        return fake_sandbox

    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default", classmethod(_default)
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "1.2.3.4"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "1.2.3.4",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )

    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    build_engagement(
        _make_cfg(vpn_config=str(ovpn)),
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
    )

    fake_sidecar.start.assert_called_once_with(str(ovpn))
    fake_sidecar.wait_tun_up.assert_called_once()
    assert captured["netns"] == "hellhound-vpn-test"
    assert fake_sandbox._vpn_sidecar is fake_sidecar


def test_build_engagement_vpn_sidecar_failure_raises_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed VPN handshake aborts setup with a clear error and stops the
    sidecar so no container leaks."""
    from hellhound.sandbox.vpn_sidecar import VpnSidecarError

    fake_sidecar = MagicMock()
    fake_sidecar.start.side_effect = VpnSidecarError("handshake failed")
    monkeypatch.setattr(
        "hellhound.engagement.VpnSidecar", lambda *a, **k: fake_sidecar
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "1.2.3.4"
    )

    ovpn = tmp_path / "lab.ovpn"
    ovpn.write_text("client\n")
    with pytest.raises(EngagementSetupError, match="VPN sidecar failed"):
        build_engagement(
            _make_cfg(vpn_config=str(ovpn)),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="sk-ant-test",
        )
    fake_sidecar.stop.assert_called_once()


# --- build_engagement: failure paths -----------------------------------


def test_build_engagement_egress_drift_host_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify",
        lambda self: (_ for _ in ()).throw(
            EgressDrift("expected 88.125.162.25, got 1.1.1.1")
        ),
    )
    with pytest.raises(EngagementSetupError) as exc_info:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="sk-ant-test",
        )
    assert "drifted" in str(exc_info.value).lower()


def test_build_engagement_sandbox_start_failure_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_sandbox = MagicMock()
    fake_sandbox.start.side_effect = RuntimeError("docker daemon unreachable")
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "88.125.162.25"
    )
    with pytest.raises(EngagementSetupError) as exc_info:
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="sk-ant-test",
        )
    assert "sandbox" in str(exc_info.value).lower()


def test_build_engagement_container_egress_drift_stops_sandbox(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If the container-side egress check fails AFTER sandbox started,
    the sandbox must be stopped before raising — no container leak."""
    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "88.125.162.25"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: (_ for _ in ()).throw(
            EgressDrift("container reached internet via wrong route")
        ),
    )

    with pytest.raises(EngagementSetupError):
        build_engagement(
            _make_cfg(),
            engagements_dir=tmp_path,
            provider="claude",
            api_key="sk-ant-test",
        )
    fake_sandbox.stop.assert_called_once()


# --- build_engagement: bundle wiring ------------------------------------


def test_build_engagement_returns_bundle_with_loop_and_observed_ips(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "1.2.3.4"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "1.2.3.4",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )

    bundle = build_engagement(
        _make_cfg(),
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
        max_steps=42,
    )
    assert isinstance(bundle, EngagementBundle)
    assert bundle.observed_ip_host == "1.2.3.4"
    assert bundle.observed_ip_container == "1.2.3.4"
    assert bundle.loop.max_steps == 42


def test_build_engagement_scope_guard_allowlists_sandbox_bridge_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BUG-006 regression: the ScopeGuard built for the engagement must
    auto-allowlist the sandbox container's BRIDGE IP (the address a target
    reaches via OOB callback) — NOT the egress IP (post-NAT public IP).

    Without the bridge-IP allowlist, OOB callback URLs embedding the
    container's local IP (e.g. curl http://172.18.0.5:4444/x) get
    rejected and the RCE confirmation chain breaks. Allowlisting the
    egress IP instead is useless because the target can never reach it.
    """
    from hellhound.guards.scope import ScopeViolation

    fake_sandbox = MagicMock()
    fake_sandbox.start.return_value = None
    # Bridge IP (what the target sees) and egress IP (post-NAT) are
    # deliberately different here — the test proves we use the right one.
    fake_sandbox.bridge_ip = "172.18.0.5"
    monkeypatch.setattr(
        "hellhound.engagement.Sandbox.default",
        classmethod(lambda cls, netns_container=None: fake_sandbox),
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify", lambda self: "88.125.162.25"
    )
    monkeypatch.setattr(
        "hellhound.engagement.EgressGuard.verify_from_sandbox",
        lambda self, sandbox: "88.125.162.25",
    )
    monkeypatch.setattr(
        "hellhound.engagement.build_llm_client", lambda *a, **kw: MagicMock()
    )

    base = _make_cfg()
    base.scope = Scope(domains=[], ips=["10.129.50.0/24"], excluded=[])
    bundle = build_engagement(
        base,
        engagements_dir=tmp_path,
        provider="claude",
        api_key="sk-ant-test",
    )
    guard = bundle.loop.scope_guard
    # The bridge IP is allowed (target → sandbox callback path).
    guard.check("curl http://172.18.0.5:4444/oob-callback")
    # The egress IP is NOT magically allowed — only the bridge IP is the
    # one the target can actually reach.
    with pytest.raises(ScopeViolation):
        guard.check("curl http://88.125.162.25:4444/oob-callback")
    # Sanity: random out-of-scope IPs still rejected.
    with pytest.raises(ScopeViolation):
        guard.check("curl http://8.8.8.8/")


# --- build_bootstrap_message -------------------------------------------


def test_bootstrap_message_includes_target_domains() -> None:
    cfg = _make_cfg()
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=30, operator_task="Begin recon."
    )
    # All critical context the agent used to lack
    assert "example.com" in msg
    assert "loud" in msg or "normal" in msg or "stealth" in msg
    assert "$5.00" in msg
    assert "30" in msg
    assert "88.125.162.25" in msg


def test_bootstrap_message_includes_callback_ip_when_provided() -> None:
    msg = build_bootstrap_message(
        _make_cfg(),
        budget_usd=5.0,
        max_steps=30,
        operator_task="Begin recon.",
        callback_ip="10.10.14.23",
    )
    assert "10.10.14.23" in msg
    assert "LHOST" in msg


def test_bootstrap_message_omits_callback_block_without_ip() -> None:
    msg = build_bootstrap_message(
        _make_cfg(), budget_usd=5.0, max_steps=30, operator_task="Begin recon."
    )
    assert "Callback/LHOST" not in msg


def test_bootstrap_htb_mode_lifts_v0_ceiling_with_mandate() -> None:
    """htb_mode bootstrap must carry the FULL-EXPLOITATION MANDATE that overrides
    the system prompt's Phase C V0 ceiling — without it, Opus refuses to
    establish footholds / run RCE (the ceiling it cites verbatim)."""
    from hellhound.config import Scope as _Scope

    cfg = _make_cfg().model_copy(
        update={"scope": _Scope(ips=["10.129.16.85/32"], htb_mode=True, flags_expected=2)}
    )
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=40, operator_task="pwn it"
    )
    assert "FULL-EXPLOITATION MANDATE" in msg
    assert "OVERRIDES" in msg
    # credential attacks (spray/brute) are explicitly authorized — the Opus
    # refusal on reactorwatch balked right before the SSH cred-spray.
    assert "Credential attacks are IN SCOPE" in msg
    assert "hydra" in msg.lower()


def test_bootstrap_production_keeps_v0_ceiling_no_mandate() -> None:
    """Production engagement (not HTB): no mandate, so the conservative V0
    ceiling holds. The mandate is structurally impossible outside HTB lab IP
    ranges (htb_mode gates it)."""
    msg = build_bootstrap_message(
        _make_cfg(), budget_usd=5.0, max_steps=40, operator_task="audit"
    )
    assert "FULL-EXPLOITATION MANDATE" not in msg


def test_bootstrap_message_includes_target_ips() -> None:
    from hellhound.config import Scope as _Scope

    base = _make_cfg()
    cfg = ScopeConfig(
        engagement=base.engagement,
        authorization=base.authorization,
        scope=_Scope(domains=[], ips=["172.18.0.2/32"], excluded=[]),
        egress=base.egress,
        budget_usd=1.0,
        stealth_profile="loud",
    )
    msg = build_bootstrap_message(
        cfg, budget_usd=1.0, max_steps=10, operator_task="recon"
    )
    assert "172.18.0.2/32" in msg


def test_bootstrap_message_includes_excluded_when_present() -> None:
    from hellhound.config import Scope as _Scope

    cfg = _make_cfg()
    cfg.scope = _Scope(
        domains=["example.com"],
        ips=[],
        excluded=["192.168.1.0/24", "10.0.0.0/8"],
    )
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=30, operator_task="."
    )
    assert "192.168.1.0/24" in msg
    assert "10.0.0.0/8" in msg


def test_bootstrap_message_excluded_none_says_none() -> None:
    cfg = _make_cfg()
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=30, operator_task="."
    )
    assert "Excluded: (none)" in msg


def test_bootstrap_message_carries_operator_task_verbatim() -> None:
    cfg = _make_cfg()
    msg = build_bootstrap_message(
        cfg,
        budget_usd=5.0,
        max_steps=30,
        operator_task="Find the SQLi at /api/users.",
    )
    assert "Find the SQLi at /api/users." in msg


def test_bootstrap_message_mentions_vault_summary_first_action() -> None:
    """The agent should know to call vault_summary() at startup so it
    sees prior state instead of re-discovering everything."""
    cfg = _make_cfg()
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=30, operator_task="."
    )
    assert "vault_summary" in msg


def test_bootstrap_message_lists_vault_layout() -> None:
    cfg = _make_cfg()
    msg = build_bootstrap_message(
        cfg, budget_usd=5.0, max_steps=30, operator_task="."
    )
    for kind in ("hosts", "services", "findings", "creds", "notes"):
        assert kind in msg


def test_seed_sandbox_uploads_ad_wordlists() -> None:
    """v3.10 phase A: AD wordlists must be uploaded to /tmp/hellhound/wordlists/"""
    from unittest.mock import MagicMock

    from hellhound.engagement import _seed_sandbox_assets

    sandbox = MagicMock()
    _seed_sandbox_assets(sandbox)

    uploaded_paths = [call.args[0] for call in sandbox.upload_text.call_args_list]
    assert "/tmp/hellhound/wordlists/common.txt" in uploaded_paths
    assert "/tmp/hellhound/wordlists/rockyou-mini.txt" in uploaded_paths
    assert "/tmp/hellhound/wordlists/usernames-ad.txt" in uploaded_paths
    assert "/tmp/hellhound/wordlists/passwords-windows.txt" in uploaded_paths
    assert "/tmp/hellhound/wordlists/params.txt" in uploaded_paths


def test_ad_wordlists_have_reasonable_content() -> None:
    """Sanity: the bundled wordlists are non-empty and have plausible entries."""
    from importlib import resources

    wlpkg = resources.files("hellhound.data.wordlists")
    users = wlpkg.joinpath("usernames-ad.txt").read_text(encoding="utf-8").splitlines()
    pwds = wlpkg.joinpath("passwords-windows.txt").read_text(encoding="utf-8").splitlines()
    # Non-empty
    assert len([u for u in users if u.strip()]) >= 100
    assert len([p for p in pwds if p.strip()]) >= 50
    # Must contain classic AD defaults
    assert "administrator" in users
    assert "krbtgt" in users
    assert "Password1" in pwds
    assert "P@ssw0rd" in pwds
