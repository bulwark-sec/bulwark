"""Scope.vhosts validation — a static vhost cannot silently widen scope.

When a domain scope is declared, every vhost must sit within it (so a stray
`attacker.com` is rejected). Pure IP / HTB engagements (no domains) keep bare
vhosts like `box.htb`. Malformed vhosts and vhosts that contradict `excluded`
are always rejected.
"""
import pytest
from pydantic import ValidationError

from hellhound.config import Scope


def test_vhost_subdomain_of_declared_domain_ok() -> None:
    s = Scope(domains=["acme.com"], vhosts=["admin.acme.com"])
    assert s.vhosts == ["admin.acme.com"]


def test_vhost_equal_to_declared_domain_ok() -> None:
    Scope(domains=["acme.com"], vhosts=["acme.com"])


def test_vhost_outside_declared_domains_rejected() -> None:
    with pytest.raises(ValidationError, match="not within any in-scope domain"):
        Scope(domains=["acme.com"], vhosts=["attacker.com"])


def test_bare_vhost_allowed_for_ip_only_engagement() -> None:
    """HTB-style: no domain scope, bare vhost tied to an in-scope IP at runtime."""
    s = Scope(domains=[], ips=["10.129.244.208/32"], vhosts=["devarea.htb"])
    assert s.vhosts == ["devarea.htb"]


def test_no_vhosts_is_fine() -> None:
    Scope(domains=["acme.com"], ips=["10.0.0.1/32"])


@pytest.mark.parametrize("bad", ["http://x.acme.com", "acme.com/admin", "a b.com", "*.acme.com"])
def test_malformed_vhost_rejected(bad: str) -> None:
    with pytest.raises(ValidationError, match="bare hostname"):
        Scope(domains=["acme.com"], vhosts=[bad])


def test_vhost_equal_to_excluded_rejected() -> None:
    with pytest.raises(ValidationError, match="also in `excluded`"):
        Scope(domains=["acme.com"], excluded=["admin.acme.com"], vhosts=["admin.acme.com"])


def test_vhost_subdomain_of_excluded_rejected() -> None:
    with pytest.raises(ValidationError, match="also in `excluded`"):
        Scope(domains=["acme.com"], excluded=["acme.com"], vhosts=["admin.acme.com"])


def test_multiple_domains_one_match_ok() -> None:
    Scope(domains=["acme.com", "corp.acme.io"], vhosts=["api.corp.acme.io"])
