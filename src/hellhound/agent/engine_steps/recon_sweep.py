"""recon_sweep — one-call reconnaissance orchestrator (R1).

Folds the scattered single-shot recon intents into one deterministic
funnel and writes the result straight into the vault (so it auto-populates
the offensive graph):

    subdomain enum  →  per-host HTTP probe + tech fingerprint  →  port scan

Hosts and services are materialised as vault notes; detected technologies
are run through the offline CVE catalog so the agent gets an actionable
next-hint instead of a pile of raw output. Stealth profile is respected via
the same `resolve_command` catalog the `recon` tool uses.
"""
import json
import re
from typing import Any

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.tool_helpers.web import _dispatch_browser
from hellhound.data.cve_catalog import lookup as cve_lookup
from hellhound.guards import ScopeGuard, ScopeViolation
from hellhound.sandbox import Sandbox
from hellhound.stealth.catalog import resolve_command
from hellhound.stealth.profile import get_profile
from hellhound.vault.schema import Host, ObservationEvidence, Service

MAX_HOSTS = 25  # cap the surface we materialise from a noisy subdomain list
MAX_PROBE = 15  # cap HTTP probes so a wide sweep stays bounded
_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$")
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


# ---------- pure helpers (heavily unit-tested) ----------

def strip_scheme(target: str) -> str:
    """Reduce a URL/target to a bare host (no scheme, port, or path)."""
    t = re.sub(r"^[a-zA-Z]+://", "", target.strip())
    t = t.split("/", 1)[0]
    t = t.split(":", 1)[0]
    return t.lower()


def split_target(target: str) -> tuple[str, str, int | None]:
    """Split a URL/host[:port] into (scheme, host, port|None).

    The HTTP probe must keep the port: an app on :3000 isn't reachable on
    :80. Surfaced by a real run against Juice Shop on :3000.
    """
    raw = target.strip()
    m = re.match(r"^([a-zA-Z]+)://", raw)
    scheme = m.group(1).lower() if m else "http"
    rest = re.sub(r"^[a-zA-Z]+://", "", raw).split("/", 1)[0]
    if ":" in rest:
        host, _, port_str = rest.partition(":")
        port = int(port_str) if port_str.isdigit() else None
    else:
        host, port = rest, None
    return scheme, host.lower(), port


def looks_like_domain(host: str) -> bool:
    """True for a registrable domain we can subdomain-enumerate (not an IP)."""
    if _IPV4_RE.match(host):
        return False
    return host.count(".") >= 1


def slug(host: str) -> str:
    return re.sub(r"[^a-z0-9.\-]+", "-", host.lower()).strip("-") or "host"


def parse_subfinder(stdout: str, root: str) -> list[str]:
    """One host per line → in-scope subdomains of ``root``, deduped, ordered."""
    out: list[str] = []
    seen: set[str] = set()
    root = root.lower()
    for raw in stdout.splitlines():
        h = raw.strip().lower()
        if not h or " " in h:
            continue
        if (h == root or h.endswith("." + root)) and h not in seen:
            seen.add(h)
            out.append(h)
    return out


def parse_nmap(stdout: str) -> list[dict[str, Any]]:
    """Parse the ``PORT STATE SERVICE VERSION`` table → open-service dicts."""
    services: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        m = _PORT_RE.match(line.strip())
        if not m:
            continue
        port, proto, service, banner = m.groups()
        services.append({
            "port": int(port),
            "protocol": proto,
            "service": service,
            "banner": (banner or "").strip() or None,
        })
    return services


def parse_http_response(stdout: str) -> tuple[int | None, dict[str, str], list[str], str]:
    """Split a ``curl -i`` response → (status, headers, set-cookies, body).

    Header keys are lower-cased; Set-Cookie values are collected separately
    (a dict would collapse multiple cookies). The body is everything after
    the first blank line.
    """
    status: int | None = None
    headers: dict[str, str] = {}
    cookies: list[str] = []
    lines = stdout.replace("\r\n", "\n").split("\n")
    i = 0
    if lines and lines[0].startswith("HTTP/"):
        parts = lines[0].split()
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
        i = 1
    while i < len(lines):
        line = lines[i]
        if line == "":
            i += 1
            break
        if ":" in line:
            key, _, val = line.partition(":")
            key = key.strip().lower()
            val = val.strip()
            if key == "set-cookie":
                cookies.append(val)
            else:
                headers[key] = val
        i += 1
    body = "\n".join(lines[i:])
    return status, headers, cookies, body


# Tech signatures — (marker, tech name). Header/cookie/body matched
# case-insensitively. Versioned tech ("nginx/1.24.0") is taken verbatim from
# Server / X-Powered-By so the CVE lookup gets a real version.
_COOKIE_SIG: dict[str, str] = {
    "phpsessid": "PHP", "jsessionid": "Java", "asp.net_sessionid": "ASP.NET",
    "laravel_session": "Laravel", "connect.sid": "Express",
    "csrftoken": "Django", "ci_session": "CodeIgniter",
    "wordpress_": "WordPress",
}
_BODY_SIG: list[tuple[str, str]] = [
    ("/wp-content/", "WordPress"), ("wp-json", "WordPress"),
    ("__NEXT_DATA__", "Next.js"), ("ng-version", "Angular"),
    ("data-reactroot", "React"), ("__nuxt", "Nuxt.js"),
    ("Drupal.settings", "Drupal"), ("/sites/all/", "Drupal"),
    ("/_next/static/", "Next.js"), ("window.__NUXT__", "Nuxt.js"),
]
_GENERATOR_RE = re.compile(
    r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', re.IGNORECASE
)


def fingerprint_tech(headers: dict[str, str], cookies: list[str], body: str) -> list[str]:
    """Best-effort tech-stack fingerprint from headers, cookies and body.

    Returns a deduped, order-preserving list. Versioned entries keep their
    version (``nginx/1.24.0``) so callers can feed them to the CVE catalog.
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(value: str) -> None:
        v = value.strip()
        key = v.lower()
        if v and key not in seen:
            seen.add(key)
            out.append(v)

    lower_headers = {k.lower(): v for k, v in headers.items()}
    if lower_headers.get("server"):
        add(lower_headers["server"])
    if lower_headers.get("x-powered-by"):
        add(lower_headers["x-powered-by"])
    if lower_headers.get("x-generator"):
        add(lower_headers["x-generator"])

    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip().lower()
        for marker, tech in _COOKIE_SIG.items():
            if name.startswith(marker):
                add(tech)

    gen = _GENERATOR_RE.search(body)
    if gen:
        add(gen.group(1).strip())
    body_lower = body.lower()
    for marker, tech in _BODY_SIG:
        if marker.lower() in body_lower:
            add(tech)
    return out


def split_component_version(tech: str) -> tuple[str, str | None]:
    """``nginx/1.24.0`` → (``nginx``, ``1.24.0``); ``React`` → (``React``, None)."""
    name, _, ver = tech.partition("/")
    ver = ver.strip()
    return name.strip(), (ver or None)


# ---------- SPA fallback via the headless browser ----------

# Runs in the page after the JS renders. Detects the SPA framework from the
# live DOM/globals (the raw HTML carries none of this) and collects loaded
# resource URLs + anchors as an endpoint seed. Kept as a single-line function
# expression so it survives the controller's `page.evaluate(<string>)`.
_RECON_JS = (
    # Wrapped as an IIFE: the controller does page.evaluate(<string>), which
    # treats the string as an EXPRESSION — a bare arrow function would be
    # created but never called, so it must invoke itself.
    "(async () => {"
    "function det(){var t=[];function a(x){if(x&&t.indexOf(x)<0)t.push(x);}"
    "var ng=document.querySelector('[ng-version]');"
    "if(ng)a('Angular/'+ng.getAttribute('ng-version'));"
    "else if(window.getAllAngularRootElements||window.ng)a('Angular');"
    "if(window.React||window.__REACT_DEVTOOLS_GLOBAL_HOOK__||document.querySelector('[data-reactroot]'))a('React');"
    "if(window.__NEXT_DATA__)a('Next.js');if(window.__NUXT__)a('Nuxt.js');"
    "if(window.Vue||document.querySelector('[data-v-app]'))a('Vue');"
    "if(window.jQuery)a('jQuery'+(window.jQuery.fn&&window.jQuery.fn.jquery?'/'+window.jQuery.fn.jquery:''));"
    "var g=document.querySelector('meta[name=generator]');if(g)a(g.getAttribute('content'));"
    "var e={};try{performance.getEntriesByType('resource').forEach(function(r){e[r.name]=1;});}catch(x){}"
    "document.querySelectorAll('a[href]').forEach(function(n){e[n.href]=1;});"
    "document.querySelectorAll('script[src]').forEach(function(n){e[n.src]=1;});"
    "return {tech:t,endpoints:Object.keys(e).slice(0,200)};}"
    # SPAs bootstrap AFTER the load event, so poll briefly for the framework
    # markers to appear before fingerprinting (else Angular/React go undetected).
    "for(var i=0;i<15;i++){"
    "if(document.querySelector('[ng-version],[data-reactroot],[data-v-app]')||window.React||window.Vue||window.__NEXT_DATA__)break;"
    "await new Promise(function(r){setTimeout(r,200);});}"
    "return det();})()"
)


def browser_recon(
    sandbox: Sandbox, scope: ScopeGuard, url: str, *, timeout_ms: int = 20000,
) -> dict[str, Any]:
    """Render ``url`` with the headless browser and read tech + endpoints from
    the post-JS DOM — the only way to fingerprint a SPA, whose raw HTML is an
    empty shell. Returns ``{tech, dom_endpoints, network}`` or ``{}`` on any
    failure (the browser is best-effort and must never abort the sweep)."""
    try:
        content, is_err = _dispatch_browser(
            {"op": "evaluate", "url": url, "script": _RECON_JS, "timeout_ms": timeout_ms},
            sandbox=sandbox, scope_guard=scope,
        )
    except Exception:  # browser is best-effort — never abort the sweep
        return {}
    if is_err:
        return {}
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError):
        return {}
    result = data.get("result")
    tech = result.get("tech", []) if isinstance(result, dict) else []
    dom_eps = result.get("endpoints", []) if isinstance(result, dict) else []
    network = data.get("network_log") if isinstance(data.get("network_log"), list) else []
    return {"tech": list(tech), "dom_endpoints": list(dom_eps), "network": list(network)}


# ---------- the cascade ----------

def _write_host(ctx: StepContext, hostname: str, *, alive: bool | None, tech: list[str]) -> None:
    host = Host(hostname=hostname, alive=alive, tech_stack=tech)
    ctx.vault.write_note(
        path=f"hosts/{slug(hostname)}.md",
        model=host,
        body=(
            f"# {hostname}\n\nDiscovered by `recon_sweep`.\n"
            + (f"\nTech: {', '.join(tech)}\n" if tech else "")
        ),
    )


def _write_service(ctx: StepContext, host: str, svc: dict[str, Any]) -> None:
    service = Service(
        host=host, port=int(svc["port"]), protocol=svc["protocol"],
        service=svc["service"], banner=svc.get("banner"),
    )
    ctx.vault.write_note(
        path=f"services/{slug(host)}-{svc['port']}.md",
        model=service,
        body=f"# {host}:{svc['port']}/{svc['service']}\n\nFound by `recon_sweep`.\n",
    )


@register_step(
    name="recon_sweep",
    description=(
        "Map a target's whole attack surface in one call. Runs the recon "
        "funnel — subdomain enumeration → per-host HTTP probe + tech "
        "fingerprint → port scan — and writes every host and service into the "
        "vault (they appear immediately on the offensive graph). Detected "
        "technologies are checked against the CVE catalog so you get an "
        "actionable next move, not raw output. Respects the active stealth "
        "profile. Use this FIRST on a fresh target instead of stitching "
        "subdomain_enum / port_scan / http_probe by hand. "
        "Args: target (domain or host/URL)."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Domain (acme.com) or host/URL to map.",
            },
        },
        "required": ["target"],
    },
    default_timeout_s=300,
)
def step_recon_sweep(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="recon_sweep requires a 'target'")
    scheme, primary, primary_port = split_target(target)
    profile = get_profile(ctx.scope.stealth_profile)

    # --- stage 1: subdomain enumeration ---
    hosts: list[str] = [primary]
    if looks_like_domain(primary):
        try:
            res = ctx.exec(resolve_command(profile, "subdomain_enum", primary), timeout=ctx.timeout_s)
            for h in parse_subfinder(res.stdout, primary):
                if h not in hosts:
                    hosts.append(h)
        except (ScopeViolation, Exception):
            pass
    hosts = hosts[:MAX_HOSTS]

    # --- stage 2: per-host HTTP probe + tech fingerprint ---
    all_tech: list[str] = []
    alive_count = 0
    for h in hosts[:MAX_PROBE]:
        # The primary target keeps its scheme + port (e.g. :3000); discovered
        # subdomains default to plain http on the standard port.
        probe_url = (
            f"{scheme}://{h}:{primary_port}/" if h == primary and primary_port
            else f"{scheme if h == primary else 'http'}://{h}/"
        )
        try:
            r = ctx.http("GET", probe_url, timeout=10)
        except (ScopeViolation, Exception):
            _write_host(ctx, h, alive=None, tech=[])
            continue
        status, headers, cookies, body = parse_http_response(r.stdout)
        tech = fingerprint_tech(headers, cookies, body)
        alive = status is not None
        if alive:
            alive_count += 1
        _write_host(ctx, h, alive=alive, tech=tech)
        for t in tech:
            if t not in all_tech:
                all_tech.append(t)

    # --- SPA fallback: the raw HTML of a single-page app is an empty shell,
    # so a live target with zero fingerprints is the signal to render it in
    # the headless browser and read the framework from the post-JS DOM. ---
    if alive_count and not all_tech:
        primary_url = (
            f"{scheme}://{primary}:{primary_port}/" if primary_port
            else f"{scheme}://{primary}/"
        )
        rendered = browser_recon(ctx.sandbox, ctx.scope, primary_url)
        for t in rendered.get("tech", []):
            if t not in all_tech:
                all_tech.append(t)
        if rendered.get("tech"):
            _write_host(ctx, primary, alive=True, tech=list(all_tech))

    # --- stage 3: port scan the primary host ---
    services: list[dict[str, Any]] = []
    try:
        pr = ctx.exec(resolve_command(profile, "port_scan", primary), timeout=ctx.timeout_s)
        services = parse_nmap(pr.stdout)
        for svc in services:
            _write_service(ctx, primary, svc)
    except (ScopeViolation, Exception):
        pass

    # --- detected-tech → CVE catalog ---
    cve_hits: list[str] = []
    for entry in all_tech:
        name, ver = split_component_version(entry)
        if not ver:
            continue
        lr = cve_lookup(name.lower(), ver)
        if lr.component_known and lr.matches:
            ids = ", ".join(m.cve_id for m in lr.matches[:3])
            cve_hits.append(f"{name} {ver} → {len(lr.matches)} CVE(s) ({ids})")

    msg = (
        f"swept {primary}: {len(hosts)} host(s) ({alive_count} alive), "
        f"{len(services)} service(s), {len(all_tech)} tech fingerprint(s)"
    )
    if cve_hits:
        next_hint = "known CVEs in stack — " + "; ".join(cve_hits) + ". Call cve_lookup for detail / nuclei next."
    elif all_tech:
        next_hint = "stack: " + ", ".join(all_tech) + ". Run web_app_unauth playbook next."
    else:
        next_hint = "no tech fingerprinted — try a directed http() probe or run scan_low_hanging_files."

    passed = len(hosts) > 1 or bool(services) or bool(all_tech)
    return StepResult(
        passed=passed,
        evidence=[ObservationEvidence(text=msg)],
        message=msg,
        next_hint=next_hint,
    )
