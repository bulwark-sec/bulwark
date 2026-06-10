"""cloud_bucket_hunt — discover exposed cloud storage (R5, OSINT).

Generates candidate bucket names from the target's name (acme, acme-backup,
acme-dev, acme-assets, …) and probes them across AWS S3, Google Cloud
Storage and Azure Blob. A publicly *listable* bucket is a critical
recon win — it often holds backups, configs, PII or secrets. Probes hit
third-party storage endpoints (not the engagement target), so the requests
are host-side and not scope-checked, exactly like the crt.sh / breach-DB
OSINT lookups. No API key required.
"""
import urllib.error
import urllib.request

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.agent.engine_steps.recon_sweep import slug, strip_scheme
from hellhound.vault.schema import Finding, HttpRequestEvidence, ObservationEvidence

MAX_CANDIDATES = 40
_SUFFIXES = [
    "", "-prod", "-dev", "-staging", "-stage", "-test", "-backup", "-backups",
    "-assets", "-static", "-media", "-uploads", "-data", "-files", "-logs",
    "-public", "-private", "-internal", "-cdn", "-images", "-web", "-app",
]
_LISTABLE_MARKERS = ("<ListBucketResult", "<EnumerationResults", "<Contents>", "<Blob>")
_EXISTS_MARKERS = ("AccessDenied", "<Code>AccessDenied", "InvalidAccessKeyId", "all access to this object has been disabled")


# ---------- pure helpers ----------

def bucket_candidates(domain: str) -> list[str]:
    """Candidate bucket names derived from the target's name.

    Roots: the first label, the dotted→hyphen form, and the flattened form
    (acme / acme-com / acmecom). Suffixes are applied outermost so the cap
    keeps coverage across all roots for the most common affixes.
    """
    base = strip_scheme(domain)
    roots: list[str] = []
    for root in (base.split(".")[0], base.replace(".", "-"), base.replace(".", "")):
        if root and root not in roots:
            roots.append(root)
    out: list[str] = []
    seen: set[str] = set()
    for suffix in _SUFFIXES:
        for root in roots:
            name = f"{root}{suffix}"
            if name not in seen:
                seen.add(name)
                out.append(name)
    return out[:MAX_CANDIDATES]


def bucket_urls(name: str) -> list[tuple[str, str]]:
    """(provider, url) probes for one candidate name across the big three."""
    return [
        ("s3", f"https://{name}.s3.amazonaws.com/"),
        ("gcs", f"https://storage.googleapis.com/{name}/"),
        ("azure", f"https://{name}.blob.core.windows.net/{name}?restype=container&comp=list"),
    ]


def classify_bucket(status: int | None, body: str) -> str | None:
    """``listable`` (public + enumerable), ``exists`` (private but real), or None."""
    if status is None:
        return None
    if status == 200 and any(m in body for m in _LISTABLE_MARKERS):
        return "listable"
    if status in (200, 403) and any(m in body for m in _EXISTS_MARKERS):
        return "exists"
    return None


# ---------- host-side probe (not scope-checked, like other OSINT) ----------

def probe_bucket_http(url: str, *, timeout: int = 8) -> tuple[int | None, str]:
    """GET a storage URL. Best-effort: (None, '') on any network failure."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:  # 403/404 carry a useful body
        try:
            return exc.code, exc.read(65536).decode("utf-8", "replace")
        except Exception:
            return exc.code, ""
    except Exception:
        return None, ""


# ---------- the cascade ----------

@register_step(
    name="cloud_bucket_hunt",
    description=(
        "Discover exposed cloud storage for the target. Derives candidate "
        "bucket names from the org name (acme, acme-backup, acme-dev, "
        "acme-assets, …) and probes AWS S3, Google Cloud Storage and Azure "
        "Blob. A publicly listable bucket is recorded as a HIGH finding (it "
        "usually holds backups / configs / secrets); buckets that exist but "
        "are private are noted as a softer signal. Passive OSINT — hits "
        "third-party storage, not the engagement target, and needs no API "
        "key. Args: target (domain or org name)."
    ),
    input_schema={
        "type": "object",
        "properties": {"target": {"type": "string", "description": "Domain or org name."}},
        "required": ["target"],
    },
    default_timeout_s=180,
)
def step_cloud_bucket_hunt(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    if not target:
        return StepResult(passed=False, message="cloud_bucket_hunt requires a 'target'")
    domain = strip_scheme(target)

    listable: list[tuple[str, str, str, int | None]] = []  # (name, provider, url, status)
    private: list[tuple[str, str, str, int | None]] = []
    for name in bucket_candidates(domain):
        for provider, url in bucket_urls(name):
            status, body = probe_bucket_http(url)
            verdict = classify_bucket(status, body)
            if verdict == "listable":
                listable.append((name, provider, url, status))
            elif verdict == "exists":
                private.append((name, provider, url, status))

    if not listable and not private:
        return StepResult(
            passed=False,
            message=f"no exposed cloud buckets found for {domain}",
            next_hint="try GitHub/code search or a wider keyword set",
        )

    # Inventory note.
    notes_dir = ctx.vault.root / "notes"
    notes_dir.mkdir(parents=True, exist_ok=True)
    (notes_dir / f"cloud-buckets-{slug(domain)}.md").write_text(
        f"# Cloud storage — {domain}\n\n"
        f"{len(listable)} listable, {len(private)} private-but-present.\n\n"
        f"## Public / listable\n"
        + ("\n".join(f"- [{p}] {u}" for _n, p, u, _s in listable) or "_none_")
        + "\n\n## Exists (private)\n"
        + ("\n".join(f"- [{p}] {u}" for _n, p, u, _s in private) or "_none_") + "\n"
    )

    finding_id: str | None = None
    for name, provider, url, status in listable:
        fid = ctx.vault.next_finding_id()
        try:
            finding = validate_finding(Finding(
                id=fid,
                title=f"Public {provider.upper()} bucket listable: {name}",
                host=domain, port=443, cvss=7.5, cwe="CWE-200",
                cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                status="confirmed",
                evidence=[
                    HttpRequestEvidence(
                        method="GET", url=url, status=status,
                        excerpt=f"{provider} bucket '{name}' returns a public object listing",
                    ),
                    ObservationEvidence(
                        text=f"{provider} bucket '{name}' is publicly listable at {url}",
                    ),
                ],
            ))
        except EvidenceError:
            # The probe came back without a real HTTP status code, so this
            # "listable" verdict can't prove itself — skip it rather than
            # rubber-stamp an unprovable confirmation.
            continue
        finding_id = finding_id or fid
        ctx.vault.write_note(
            path=f"findings/{fid}-public-bucket-{slug(name)}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"`{url}` returns a public object listing — anyone can enumerate "
                f"and download its contents. Cloud buckets routinely hold "
                f"backups, configs, credentials and PII.\n\n"
                f"Next: download the listing, grep for secrets / .env / dumps / "
                f"keys, and pivot on anything sensitive.\n"
            ),
        )

    msg = f"cloud_bucket_hunt {domain}: {len(listable)} listable, {len(private)} private bucket(s)"
    hint = (
        f"{len(listable)} PUBLIC bucket(s) — download & grep for secrets/PII"
        if listable else f"{len(private)} bucket(s) exist but are private — try other keywords"
    )
    _n0, _p0, url0, status0 = (listable or private)[0]
    return StepResult(
        passed=True,
        evidence=[HttpRequestEvidence(
            method="GET", url=url0, status=status0, excerpt=msg,
        )],
        message=msg,
        finding_id=finding_id,
        next_hint=hint,
    )
