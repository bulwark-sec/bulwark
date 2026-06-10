"""dns_deep — deep DNS reconnaissance (R4).

Three discovery techniques the single subfinder pass misses:

  - Certificate transparency (crt.sh)  — passive; every cert ever issued
    for the domain leaks its subdomains.
  - Zone transfer (AXFR)               — active; a misconfigured authoritative
    nameserver dumps the entire zone. Both a finding and a goldmine.
  - Subdomain permutation brute        — active; resolve common prefixes
    (dev/stage/admin/vpn/internal/…) the passive sources never registered.

Every resolved/discovered host is written to the vault (so it lands on the
graph). crt.sh runs in any profile (passive); AXFR and brute are active and
skipped under a passive-only stealth profile. The crt.sh fetch is host-side
(like osint_leak_hunt), so it isn't scope-checked against the engagement.
"""
import json
import re
import urllib.request

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.engine_steps.recon_sweep import looks_like_domain, slug, strip_scheme
from hellhound.guards import ScopeViolation
from hellhound.stealth.profile import get_profile
from hellhound.vault.schema import CommandEvidence, Finding, Host, HttpRequestEvidence

MAX_PERM = 25  # bound the active brute so a deep run stays sane
MAX_HOSTS = 60
PERM_WORDS = [
    "dev", "staging", "stage", "test", "qa", "uat", "prod", "admin", "api",
    "api2", "internal", "intranet", "vpn", "mail", "webmail", "portal",
    "dashboard", "app", "beta", "demo", "git", "gitlab", "jenkins", "ci",
    "grafana", "kibana", "backup", "old", "legacy", "secure", "login",
    "sso", "auth", "db", "ftp", "files", "cdn", "static", "status", "monitor",
]
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")


# ---------- pure helpers ----------

def parse_ns(stdout: str, domain: str) -> list[str]:
    """`dig +short NS` → nameserver hostnames (trailing dot stripped)."""
    out: list[str] = []
    for line in stdout.splitlines():
        ns = line.strip().rstrip(".").lower()
        if ns and "." in ns and ns not in out:
            out.append(ns)
    return out


def parse_axfr(stdout: str, domain: str) -> list[str]:
    """Extract in-scope hostnames from an AXFR zone dump (column-0 owner names)."""
    domain = domain.lower()
    out: list[str] = []
    seen: set[str] = set()
    for line in stdout.splitlines():
        parts = line.split()
        if not parts:
            continue
        name = parts[0].rstrip(".").lower()
        if not name or name.startswith("*") or name.startswith(";"):
            continue
        if (name == domain or name.endswith("." + domain)) and name not in seen:
            seen.add(name)
            out.append(name)
    return out


_RR_RE = re.compile(r"\bIN\s+(A|AAAA|NS|SOA|MX|CNAME|TXT|PTR|SRV)\b", re.IGNORECASE)
_AXFR_FAIL = ("transfer failed", "connection timed out", "communications error", "connection refused")


def axfr_succeeded(stdout: str) -> bool:
    """True when the transfer actually returned the zone (≥2 resource records)."""
    low = stdout.lower()
    if any(marker in low for marker in _AXFR_FAIL):
        return False
    return len(_RR_RE.findall(stdout)) >= 2


def parse_crtsh(text: str, domain: str) -> list[str]:
    """Parse crt.sh JSON → in-scope subdomains (name_value, wildcards stripped)."""
    domain = domain.lower()
    out: list[str] = []
    seen: set[str] = set()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return out
    if not isinstance(data, list):
        return out
    for row in data:
        if not isinstance(row, dict):
            continue
        for raw in str(row.get("name_value", "")).split("\n"):
            h = raw.strip().lstrip("*.").lower()
            if (h == domain or h.endswith("." + domain)) and h not in seen:
                seen.add(h)
                out.append(h)
    return out


def permutations(domain: str, words: list[str]) -> list[str]:
    return [f"{w}.{domain}" for w in words]


def resolves(dig_short_stdout: str) -> bool:
    """A `dig +short A` response that contains an IPv4 means the name resolves."""
    return bool(_IPV4_RE.search(dig_short_stdout))


# ---------- host-side crt.sh fetch (not scope-checked, like osint) ----------

def fetch_crtsh(domain: str, *, timeout: int = 15) -> str:
    """Fetch crt.sh JSON for a domain. Best-effort: returns '' on any failure."""
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return str(resp.read().decode("utf-8", "replace"))
    except Exception:
        return ""


# ---------- the cascade ----------

@register_step(
    name="dns_deep",
    description=(
        "Deep DNS reconnaissance beyond the passive subdomain pass. Mines "
        "certificate transparency (crt.sh) for every subdomain ever "
        "certificated, attempts a zone transfer (AXFR) against each "
        "authoritative nameserver (a hit is both a finding and a full zone "
        "dump), and brute-forces common subdomain prefixes "
        "(dev/stage/admin/vpn/internal/…). Every discovered host is written to "
        "the vault and appears on the graph. crt.sh is passive (runs in any "
        "profile); AXFR + brute are active and skipped under passive-only "
        "profiles. Args: target (domain)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string", "description": "Domain to enumerate."}},
        "required": ["target"],
    },
    default_timeout_s=240,
)
def step_dns_deep(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    domain = strip_scheme(target)
    if not domain or not looks_like_domain(domain):
        return StepResult(passed=False, message="dns_deep requires a domain target")
    profile = get_profile(ctx.scope.stealth_profile)
    active = not profile.recon_passive_only

    discovered: list[str] = []
    seen: set[str] = set()

    def add(host: str) -> None:
        if host and host not in seen:
            seen.add(host)
            discovered.append(host)

    # --- 1. certificate transparency (passive) ---
    ct_hosts = parse_crtsh(fetch_crtsh(domain), domain)
    for h in ct_hosts:
        add(h)

    # --- 2. zone transfer (active) ---
    axfr_ns = ""
    axfr_count = 0
    axfr_cmd = ""
    axfr_dump = ""
    if active:
        try:
            ns_out = ctx.exec(f"dig +short NS {domain}", timeout=20)
            for ns in parse_ns(ns_out.stdout, domain):
                cmd = f"dig AXFR {domain} @{ns}"
                axfr_out = ctx.exec(cmd, timeout=30)
                if axfr_succeeded(axfr_out.stdout):
                    names = parse_axfr(axfr_out.stdout, domain)
                    if names:
                        axfr_ns = ns
                        axfr_count = len(names)
                        axfr_cmd = cmd
                        axfr_dump = axfr_out.stdout
                        for h in names:
                            add(h)
                        break
        except (ScopeViolation, Exception):
            pass

    # --- 3. permutation brute (active) ---
    brute_hits = 0
    if active:
        for cand in permutations(domain, PERM_WORDS)[:MAX_PERM]:
            try:
                r = ctx.exec(f"dig +short A {cand}", timeout=10)
            except (ScopeViolation, Exception):
                continue
            if resolves(r.stdout):
                brute_hits += 1
                add(cand)

    if not discovered:
        return StepResult(
            passed=False,
            message=f"dns_deep found no subdomains for {domain}",
            next_hint="passive sources empty — try recon subdomain_enum (loud) or OSINT",
        )

    for h in discovered[:MAX_HOSTS]:
        ctx.vault.write_note(
            path=f"hosts/{slug(h)}.md",
            model=Host(hostname=h, alive=None, tech_stack=[]),
            body=f"# {h}\n\nDiscovered via dns_deep.\n",
        )

    finding_id: str | None = None
    if axfr_ns:
        fid = ctx.vault.next_finding_id()
        try:
            finding = validate_finding(Finding(
                id=fid,
                title="DNS zone transfer (AXFR) allowed",
                host=domain, port=53, cvss=5.3, cwe="CWE-200",
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                status="confirmed",
                evidence=[CommandEvidence(
                    cmd=axfr_cmd,
                    output_excerpt=axfr_dump[:200],
                )],
            ))
        except EvidenceError:
            finding = None
        if finding is not None:
            finding_id = fid
            ctx.vault.write_note(
                path=f"findings/{fid}-zone-transfer-{slug(domain)}.md",
                model=finding,
                body=(
                    f"# {finding.title}\n\n"
                    f"Nameserver `{axfr_ns}` answered an AXFR for `{domain}`, "
                    f"dumping the full zone ({axfr_count} records). Every internal "
                    f"hostname is now known.\n\nNext: recon_sweep / crawl the "
                    f"interesting hosts (admin, internal, vpn, …).\n"
                ),
            )

    msg = (
        f"dns_deep {domain}: {len(discovered)} subdomain(s) "
        f"(crt.sh {len(ct_hosts)}, AXFR {axfr_count}, brute {brute_hits})"
    )
    hint = "recon_sweep / crawl the live ones (admin, internal, vpn first)"
    if axfr_ns:
        hint = f"ZONE TRANSFER on {axfr_ns} — full zone dumped. " + hint
    return StepResult(
        passed=True,
        evidence=[HttpRequestEvidence(method="GET", url=f"dns://{domain}", status=200, excerpt=msg)],
        message=msg,
        finding_id=finding_id,
        next_hint=hint,
    )
