"""Scope configuration: parses and validates scope.yaml."""
import hashlib
from datetime import date
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator, model_validator

ProfileName = Literal["loud", "normal", "stealth", "paranoid"]


def _host_within(host: str, domain: str) -> bool:
    """True if ``host`` equals ``domain`` or is a subdomain of it.

    Both are lowercased/stripped first. An empty domain never matches.
    """
    d = domain.strip().lower()
    return bool(d) and (host == d or host.endswith("." + d))


class Engagement(BaseModel):
    client: str = Field(..., min_length=1)
    date: date


class Authorization(BaseModel):
    hash: str = Field(..., pattern=r"^sha256:[a-f0-9]{64}$")
    signed_pdf: str


class Scope(BaseModel):
    domains: list[str] = Field(default_factory=list)
    ips: list[str] = Field(default_factory=list)
    excluded: list[str] = Field(default_factory=list)
    # Known virtual-host names that resolve to one of the in-scope IPs
    # (HTB-style `devarea.htb` for 10.129.244.208, etc.). Treated as
    # authorized hostnames by ScopeGuard so the agent can use the vhost
    # in HTTP `Host:` headers / curl `--resolve` flags without 1 scope
    # violation per request. The operator declares them statically in
    # scope.yaml; for runtime-discovered vhosts the agent calls
    # ScopeGuard.expand_to(host, ip) (added in v3.x).
    vhosts: list[str] = Field(default_factory=list)
    # HTB engagement mode — set automatically by config_builder when
    # the target IP falls in HTB's lab ranges (10.129.0.0/16 current,
    # 10.10.10.0/24 starting-point). When True, build_bootstrap_message
    # injects an "HTB OBJECTIVE" section telling the agent to capture
    # the two hex flags (user.txt + root.txt) and primes it for the
    # standard recon → exploit → user-shell → priv-esc → root-shell
    # chain. Stays False for production engagements so the agent
    # doesn't get HTB-specific guidance against a real customer.
    htb_mode: bool = False
    # How many 32-hex-char flags the agent is expected to capture.
    # HTB boxes = 2 (user + root), starting-point single-flag boxes = 1,
    # production engagements = 0. Surfaced in the bootstrap message so
    # the agent knows when the engagement is "done".
    flags_expected: int = 0

    @model_validator(mode="after")
    def _validate_vhosts(self) -> "Scope":
        """Keep static vhosts honest so a stray/hostile entry can't silently
        widen scope.

        - Each vhost must be a bare hostname (no scheme / path / space / wildcard).
        - A vhost may not also be excluded (a direct contradiction).
        - When a DOMAIN scope is declared, every vhost must sit within it — this
          rejects e.g. `attacker.com` when the scope is `acme.com`. Pure IP / HTB
          engagements (no domains) keep bare vhosts like `box.htb`, whose IP tie
          is enforced at runtime by ScopeGuard / register_vhost.
        """
        for vh in self.vhosts:
            v = vh.strip().lower()
            if not v or "://" in v or "/" in v or " " in v or "*" in v:
                raise ValueError(
                    f"vhost '{vh}' must be a bare hostname (no scheme, path, "
                    "space, or wildcard)"
                )
            if any(_host_within(v, ex) for ex in self.excluded):
                raise ValueError(
                    f"vhost '{vh}' is also in `excluded` — remove it from one side"
                )
            if self.domains and not any(_host_within(v, d) for d in self.domains):
                raise ValueError(
                    f"vhost '{vh}' is not within any in-scope domain "
                    f"{self.domains} — a static vhost must be a subdomain of a "
                    "declared domain. For IP/HTB targets leave `domains` empty, "
                    "or bind discovered vhosts at runtime via register_vhost "
                    "(which validates the IP is in scope)."
                )
        return self


class Egress(BaseModel):
    provider: str
    expected_ip: str


class ScopeConfig(BaseModel):
    engagement: Engagement
    authorization: Authorization
    scope: Scope
    egress: Egress
    budget_usd: float = 10.0
    stealth_profile: ProfileName = "normal"
    # Path to an OpenVPN config (.ovpn) for this engagement. When set,
    # build_engagement starts a VpnSidecar with it and the sandbox shares its
    # netns, becoming a reachable peer on the target network (so reverse-shell
    # / NTLM-capture / OOB callbacks work). None = no VPN (the sandbox uses the
    # ops-net bridge, suitable for local Docker lab targets only).
    vpn_config: str | None = None

    @field_validator("budget_usd")
    @classmethod
    def _positive_budget(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("budget_usd must be > 0")
        return v


def load_scope(path: Path) -> ScopeConfig:
    """Load and validate a scope.yaml file."""
    with path.open() as f:
        raw = yaml.safe_load(f)
    try:
        return ScopeConfig.model_validate(raw)
    except ValidationError as e:
        lines = [
            f"  {'.'.join(str(x) for x in err['loc'])}: {err['msg']}"
            for err in e.errors()
        ]
        raise ValueError(
            f"Invalid scope.yaml ({len(lines)} error(s)):\n" + "\n".join(lines)
        ) from e


# Streaming chunk size for compute_pdf_sha256 — 64 KiB balances memory
# pressure (we don't want to slurp multi-MB authorization PDFs into RAM)
# against syscall overhead.
_PDF_CHUNK_SIZE = 65536


def compute_pdf_sha256(path: Path) -> str:
    """Compute the sha256 of a PDF, return ``"sha256:<64hex>"`` (matches
    ``Authorization.hash`` regex). Streams the file to avoid loading
    multi-MB PDFs into memory.
    """
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(_PDF_CHUNK_SIZE):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"
