"""crawl — katana web crawler engine-step (R2).

The agent had no spider: endpoint inventory was manual http() calls. This
runs katana (already in the Kali image) to crawl a target — including its
JavaScript — into a deduped, in-scope endpoint inventory, flags the
high-value endpoints (params, /api, /admin, /graphql, /.git, swagger, …)
for the next move, and materialises any newly-linked in-scope hosts as
vault notes so they appear on the graph. Active recon, so it refuses to run
under a passive-only stealth profile.
"""
import re
from typing import Any
from urllib.parse import urlparse

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.engine_steps.recon_sweep import browser_recon, slug, strip_scheme
from hellhound.guards import ScopeViolation
from hellhound.stealth.profile import get_profile
from hellhound.vault.schema import Host, ObservationEvidence

MAX_ENDPOINTS = 400  # cap the inventory we materialise
_INTERESTING = (
    "/api", "/admin", "/graphql", "/upload", "/debug", "/actuator",
    "/swagger", "/openapi", "/.git", "/.env", "/internal", "/console",
    "/v1/", "/v2/", "/wp-admin", "/.well-known",
)


# ---------- pure helpers ----------

def _registrable(host: str) -> str:
    """Last two labels — a cheap registrable-domain proxy (acme.com)."""
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def in_scope_host(host: str, base_host: str) -> bool:
    """True when ``host`` is the base host or a subdomain of its registrable
    domain — keeps the crawl from wandering off-target."""
    if not host:
        return False
    reg = _registrable(base_host)
    return host in (base_host, reg) or host.endswith("." + reg)


def parse_katana(stdout: str, base_host: str) -> list[str]:
    """One URL per line → deduped, in-scope http(s) URLs, order preserved."""
    out: list[str] = []
    seen: set[str] = set()
    for raw in stdout.splitlines():
        u = raw.strip()
        if not u or not u.lower().startswith(("http://", "https://")):
            continue
        if not in_scope_host(_host_of(u), base_host):
            continue
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def interesting_endpoints(urls: list[str]) -> list[str]:
    """Subset worth a closer look: query params or a high-value path token."""
    out: list[str] = []
    for u in urls:
        low = u.lower()
        if "?" in u or any(tok in low for tok in _INTERESTING):
            out.append(u)
    return out


def endpoints_from_browser(rendered: dict[str, Any], base_host: str) -> list[str]:
    """Pull in-scope endpoints out of a browser_recon result — the DOM-seeded
    URLs plus every URL the page's network log touched (the SPA's real XHR /
    fetch API surface, which katana on the raw HTML never sees)."""
    candidates: list[str] = list(rendered.get("dom_endpoints", []))
    for line in rendered.get("network", []):
        for tok in str(line).split():
            if tok.lower().startswith(("http://", "https://")):
                candidates.append(tok)
    out: list[str] = []
    seen: set[str] = set()
    for u in candidates:
        if not u.lower().startswith(("http://", "https://")):
            continue
        if in_scope_host(_host_of(u), base_host) and u not in seen:
            seen.add(u)
            out.append(u)
    return out


def hosts_from_urls(urls: list[str], base_host: str) -> list[str]:
    """Distinct in-scope hostnames the crawl linked to, minus the base host."""
    out: list[str] = []
    seen: set[str] = set()
    for u in urls:
        h = _host_of(u)
        if h and h != base_host and in_scope_host(h, base_host) and h not in seen:
            seen.add(h)
            out.append(h)
    return out


# ---------- the cascade ----------

def _ensure_url(target: str) -> str:
    return target if re.match(r"^[a-zA-Z]+://", target) else f"http://{target}"


@register_step(
    name="crawl",
    description=(
        "Spider a web target with katana (crawls links AND JavaScript) into a "
        "deduped, in-scope endpoint inventory. Flags high-value endpoints "
        "(query params, /api, /admin, /graphql, swagger, /.git, …) and writes "
        "any newly-linked in-scope hosts to the vault (they appear on the "
        "graph). Run after recon_sweep to map the real surface before "
        "param-mining / API probing. Active recon — blocked under passive-only "
        "stealth profiles. Args: target (URL or host), optional depth."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {"type": "string", "description": "URL or host to crawl."},
            "depth": {"type": "integer", "description": "Crawl depth (default 2, loud 3)."},
        },
        "required": ["target"],
    },
    default_timeout_s=300,
)
def step_crawl(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="crawl requires a 'target'")
    profile = get_profile(ctx.scope.stealth_profile)
    if profile.recon_passive_only:
        return StepResult(
            passed=False,
            message=f"crawl is active recon — blocked under the '{profile.name}' (passive-only) profile",
            next_hint="use passive sources (recon subdomain_enum) or switch to a louder profile",
        )

    url = _ensure_url(target)
    base_host = strip_scheme(target)
    depth = int(ctx.args.get("depth") or (3 if profile.name == "loud" else 2))
    cmd = f"katana -u {url} -d {depth} -jc -silent -nc -rl {profile.nuclei_rate}"

    try:
        res = ctx.exec(cmd, timeout=ctx.timeout_s)
    except ScopeViolation as exc:
        return StepResult(passed=False, message=f"crawl blocked by scope: {exc}")

    urls = parse_katana(res.stdout, base_host)[:MAX_ENDPOINTS]
    via_browser = False
    if not urls:
        # SPA: katana on the raw HTML sees nothing — render the page and read
        # the endpoints it actually loads (DOM links + XHR/fetch network log).
        urls = endpoints_from_browser(browser_recon(ctx.sandbox, ctx.scope, url), base_host)[:MAX_ENDPOINTS]
        via_browser = bool(urls)
    if not urls:
        return StepResult(
            passed=False,
            message=f"katana crawled {url} but found no in-scope endpoints (browser fallback empty too)",
            next_hint="target may need auth, or try a directed http() probe / dir_brute",
        )

    # Materialise newly-linked hosts so they land on the graph.
    new_hosts = hosts_from_urls(urls, base_host)
    for h in new_hosts:
        ctx.vault.write_note(
            path=f"hosts/{slug(h)}.md",
            model=Host(hostname=h, alive=None, tech_stack=[]),
            body=f"# {h}\n\nDiscovered via crawl of {base_host}.\n",
        )

    interesting = interesting_endpoints(urls)
    inventory = "\n".join(f"- {u}" for u in urls)
    # Raw note (no frontmatter model) — written straight to the vault tree.
    notes_dir = ctx.vault.root / "notes"
    notes_dir.mkdir(parents=True, exist_ok=True)
    (notes_dir / f"crawl-{slug(base_host)}.md").write_text(
        f"# Crawl inventory — {base_host}\n\n"
        f"{len(urls)} in-scope endpoint(s), {len(interesting)} high-value, "
        f"{len(new_hosts)} new host(s).\n\n"
        f"## High-value\n" + ("\n".join(f"- {u}" for u in interesting[:50]) or "_none_")
        + f"\n\n## All endpoints\n{inventory}\n"
    )

    msg = (
        f"crawled {base_host}{' (browser-rendered SPA)' if via_browser else ''}: "
        f"{len(urls)} endpoint(s), {len(interesting)} high-value, "
        f"{len(new_hosts)} new host(s)"
    )
    if interesting:
        sample = ", ".join(interesting[:3])
        next_hint = (
            f"{len(interesting)} high-value endpoint(s) ({sample}) — run "
            f"param_mining_cascade on parameterised ones, probe /api & /graphql, "
            f"check /.git & swagger."
        )
    else:
        next_hint = "no obvious high-value endpoints — run content_discovery / dir_brute for hidden paths"

    return StepResult(
        passed=True,
        evidence=[ObservationEvidence(text=msg)],
        message=msg,
        next_hint=next_hint,
    )
