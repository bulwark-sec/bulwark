"""EgressGuard: confirm outbound traffic exits via expected VPN/proxy.

Two checks are exposed:

- `verify()` — host-side preflight. Useful BEFORE the Sandbox starts to
  catch a totally-down VPN. Does NOT prove the container will use the same
  exit (host VPN can be up while container routing diverges).

- `verify_from_sandbox(sandbox)` — runs the IP check INSIDE the Kali
  container via the Sandbox wrapper. This is the authoritative check —
  it verifies what the LLM-driven traffic will actually look like to
  the target. Use this once Sandbox has started. Either method raises
  EgressDrift on mismatch.
"""
import re
from collections.abc import Callable
from typing import TYPE_CHECKING

import httpx

from hellhound.config import Egress

# IPv4 / IPv6 token — used to pull the IP out of the container probe output,
# whose stdout+stderr are merged (a curl warning line would otherwise break an
# exact string match). (L1.)
_IP_TOKEN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-fA-F:]{2,}:[0-9a-fA-F:]+")

if TYPE_CHECKING:
    from hellhound.sandbox import Sandbox

DEFAULT_CHECK_URL = "https://ifconfig.me/ip"


class EgressDrift(Exception):  # noqa: N818
    """Raised when the observed egress IP does not match the expected one."""


def _default_fetcher() -> str:
    """Live fetch of the current egress IP. Used only when no fetcher injected."""
    r = httpx.get(DEFAULT_CHECK_URL, timeout=5.0)
    r.raise_for_status()
    return r.text.strip()


class EgressGuard:
    """Verify that outbound traffic exits via the configured VPN/proxy."""

    def __init__(
        self,
        egress: Egress,
        fetcher: Callable[[], str] | None = None,
    ):
        self.egress = egress
        self._fetch = fetcher or _default_fetcher

    def verify(self) -> str:
        """Host-side preflight. Fetch current egress IP from THIS process.

        Returns the observed IP on success; raises EgressDrift on mismatch.
        Does NOT prove the container will use the same exit — for that, call
        verify_from_sandbox(sandbox) after Sandbox.start().
        """
        observed = self._fetch()
        if observed != self.egress.expected_ip:
            raise EgressDrift(
                f"egress drift (host): expected {self.egress.expected_ip}, observed {observed}"
            )
        return observed

    def verify_from_sandbox(self, sandbox: "Sandbox") -> str:
        """Authoritative check: run the IP probe INSIDE the running sandbox container.

        This is the correct side of the isolation boundary — the host-side
        verify() can show VPN green while the container leaks directly.
        Returns the IP observed from the container; raises EgressDrift on
        mismatch (or sandbox failure).
        """
        result = sandbox.execute(f"curl -fsS --max-time 5 {DEFAULT_CHECK_URL}")
        if result.exit_code != 0:
            raise EgressDrift(
                f"egress check failed in container (exit {result.exit_code}): "
                f"{result.stdout[:200]}"
            )
        observed = result.stdout.strip()
        # stdout+stderr are merged (demux=False), so a curl warning line would
        # break an exact match — extract the IP token(s) and check the expected
        # one is present instead of comparing the whole blob. (L1.)
        if self.egress.expected_ip not in _IP_TOKEN.findall(observed):
            raise EgressDrift(
                f"egress drift (container): expected {self.egress.expected_ip}, "
                f"observed {observed or '<empty>'}"
            )
        return self.egress.expected_ip
