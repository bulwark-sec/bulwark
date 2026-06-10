"""Deterministic propagation rules — turn a confirmed Finding into
follow-up Suggestions for the agent's next move.

Unlike the LLM-based [[chain_reasoner]] (creative chain hypotheses),
propagation is RULE-BASED:
- zero token cost (pure pattern match on Finding.cwe / status)
- deterministic — same input always produces the same suggestions
- safety net for obvious next moves the LLM might miss when context fills

The seed rules implement the four patterns from
docs/offensive-capability-roadmap.md §6.7:

  1. XSS confirmed       → steal session / CSRF token via the `browser` tool
  2. SSRF confirmed      → IMDS pivot (AWS / GCP / Azure) + internal range
  3. File read confirmed → hunt .env / wp-config.php / .git / ~/.aws/credentials
  4. Default creds       → spray same user/pass across other in-scope services

AgentLoop hook: `_propagate_for_new_findings()` runs after the LLM chain
reasoner, emits `propagation.suggested` events, and writes one audit
entry per Suggestion. The agent reads the suggestion text on its next
turn (via vault_summary / recall on the trigger finding's exploitation
chain notes — or, when enabled, via direct injection into the next user
message).
"""
from collections.abc import Callable
from dataclasses import dataclass

from hellhound.vault.schema import Finding


@dataclass(frozen=True)
class Suggestion:
    """One propagation suggestion derived from a triggered Finding.

    `cascade_hint` is a short, agent-readable line describing the
    suggested tool / cascade call (with concrete args where possible).
    `reasoning` is one or two sentences justifying the suggestion — the
    agent reads this to decide whether the next move is worth the budget.
    `severity_hint` lets the UI rank suggestions by urgency without
    re-running the cost reasoning.
    """

    rule_name: str
    trigger_finding_id: str
    title: str
    reasoning: str
    cascade_hint: str
    severity_hint: float


@dataclass(frozen=True)
class Rule:
    """A (predicate, factory) pair registered in the global RULES list.

    predicate: given a Finding, return True if the rule applies.
    factory: given a matching Finding, return a Suggestion (or None
    when an edge case the predicate couldn't cleanly express applies).
    """

    name: str
    predicate: Callable[[Finding], bool]
    factory: Callable[[Finding], "Suggestion | None"]


# CWE families recognised by the seed rules. Kept as module-level sets
# so adding a sibling CWE (e.g. CWE-1023 for XSS via incomplete filter)
# is a one-line change without touching factory functions.
_XSS_CWES = frozenset({"CWE-79", "CWE-80", "CWE-83", "CWE-87"})
_SSRF_CWES = frozenset({"CWE-918", "CWE-441"})
_FILE_READ_CWES = frozenset({"CWE-22", "CWE-23", "CWE-35", "CWE-200", "CWE-611"})
_DEFAULT_CREDS_CWES = frozenset({"CWE-521", "CWE-798", "CWE-1392"})


# EXPLOIT-3 — weaponize-first routing. When a finding maps a known exploit
# CHAIN we already ship as a run_playbook recipe, the deterministic move is
# to run that playbook (not to drift into SSH brute-force). Two match paths,
# tried in order: (1) a keyword/CVE in the Finding.title, (2) the CWE family.
# Title keywords are lowercased substrings; the first group that matches wins.
_CHAIN_PLAYBOOK_BY_KEYWORD: tuple[tuple[tuple[str, ...], str], ...] = (
    (
        ("cve-2025-29927", "x-middleware-subrequest", "middleware bypass",
         "middleware auth", "next.js middleware"),
        "nextjs_middleware_bypass",
    ),
    (
        ("pickle", "mlflow", "__reduce__", "model deserial", "joblib",
         "insecure deserial", "unsafe deserial"),
        "ml_pickle_rce",
    ),
    (
        ("local file inclusion", "lfi", "path traversal", "directory traversal"),
        "lfi_exploit",
    ),
    (
        ("command injection", "os command", "shell injection", "rce via"),
        "confirm_command_injection",
    ),
)

# Fallback when the title carries no recognizable keyword: map the CWE family
# to the chain playbook that weaponizes it.
_CWE_CHAIN_PLAYBOOK: dict[str, str] = {
    "CWE-502": "ml_pickle_rce",   # deserialization of untrusted data
    "CWE-22": "lfi_exploit",
    "CWE-23": "lfi_exploit",
    "CWE-98": "lfi_exploit",      # PHP remote/local file inclusion
    "CWE-78": "confirm_command_injection",
}


# --- Rule factories -----------------------------------------------------


def _xss_to_session_theft(f: Finding) -> Suggestion | None:
    origin = f"{f.host}:{f.port}"
    cascade_hint = (
        f"browser{{op:'evaluate', url:'https://{origin}/', "
        "script:'JSON.stringify({cookie:document.cookie, csrf:"
        'document.querySelector("meta[name=csrf-token]")?.content})\'}'
    )
    return Suggestion(
        rule_name="xss_to_session_theft",
        trigger_finding_id=f.id,
        title="Weaponize confirmed XSS — steal session / CSRF token",
        reasoning=(
            f"Confirmed XSS at {origin} means JavaScript runs in the "
            "victim's origin. Extract document.cookie + any CSRF meta tag "
            "via the browser tool's evaluate op, then escalate to "
            "authenticated actions in that origin."
        ),
        cascade_hint=cascade_hint,
        severity_hint=8.0,
    )


def _ssrf_to_imds(f: Finding) -> Suggestion | None:
    return Suggestion(
        rule_name="ssrf_to_imds",
        trigger_finding_id=f.id,
        title="Pivot confirmed SSRF — cloud IMDS + internal range",
        reasoning=(
            f"Confirmed SSRF at {f.host}:{f.port}. Cloud metadata "
            "endpoints (AWS 169.254.169.254 latest/meta-data/iam, GCP "
            "metadata.google.internal with Metadata-Flavor:Google, "
            "Azure 169.254.169.254 with Metadata:true) often yield "
            "instance role credentials. Also probe 10/8, 172.16/12 and "
            "192.168/16 for internal services unreachable from outside."
        ),
        cascade_hint=(
            "Re-run ssrf_probe_cascade against the same SSRF sink with "
            "method=imds_aws → imds_gcp → imds_azure → internal_range "
            "(those probe sets are already wired into the cascade)."
        ),
        severity_hint=9.0,
    )


def _file_read_secrets_hunt(f: Finding) -> Suggestion | None:
    return Suggestion(
        rule_name="file_read_secrets_hunt",
        trigger_finding_id=f.id,
        title="Hunt secrets via confirmed file-read primitive",
        reasoning=(
            f"Confirmed file disclosure at {f.host}:{f.port}. Standard "
            "secret-store targets (one of these usually pivots far beyond "
            "the original vuln): .env (Rails/Laravel/Node DB creds + API "
            "keys), wp-config.php (WordPress DB creds + AUTH_KEY salts), "
            ".git/config (repo URL with embedded HTTP basic auth), "
            "~/.aws/credentials (cloud session tokens), /proc/self/environ "
            "(injected env from the process)."
        ),
        cascade_hint=(
            "Re-run lfi_payload_cascade against the same sink at "
            f"{f.host}:{f.port} with paths=['.env','wp-config.php',"
            "'config/database.yml','.git/config','/root/.aws/credentials',"
            "'/home/*/.aws/credentials','/proc/self/environ']."
        ),
        severity_hint=8.5,
    )


def _default_creds_horizontal_spray(f: Finding) -> Suggestion | None:
    return Suggestion(
        rule_name="default_creds_horizontal_spray",
        trigger_finding_id=f.id,
        title="Horizontal-spray confirmed default creds across in-scope services",
        reasoning=(
            "Default / hardcoded credentials work on at least one service "
            "in scope. Operators reusing the same passwords is the "
            "dominant pattern. Spray the same user / pass against every "
            "other discovered authn surface (SSH, FTP, RDP, web admin "
            "panels, database ports) before pivoting elsewhere."
        ),
        cascade_hint=(
            "For each entry in vault/services/ that exposes an authn "
            "surface, run hydra_brute with the recovered credentials "
            "(from the vault credentials/ entry backing this finding)."
        ),
        severity_hint=8.5,
    )


def _match_chain_playbook(f: Finding) -> str | None:
    """Return the run_playbook name that weaponizes this finding, or None.

    Title keywords win over CWE so a precise CVE match (e.g.
    CVE-2025-29927 → nextjs_middleware_bypass) beats the coarser CWE
    fallback (e.g. CWE-502 → ml_pickle_rce)."""
    title = (f.title or "").lower()
    for keywords, playbook in _CHAIN_PLAYBOOK_BY_KEYWORD:
        if any(kw in title for kw in keywords):
            return playbook
    if f.cwe is not None:
        return _CWE_CHAIN_PLAYBOOK.get(f.cwe)
    return None


def _weaponize_with_playbook(f: Finding) -> Suggestion | None:
    playbook = _match_chain_playbook(f)
    if playbook is None:
        return None
    target = f"{f.host}:{f.port}"
    return Suggestion(
        rule_name="weaponize_with_playbook",
        trigger_finding_id=f.id,
        title=f"Weaponize {f.id} — run the {playbook} exploit chain",
        reasoning=(
            f"Finding {f.id} ('{f.title}') maps a known exploit chain we "
            f"ship as a step-by-step recipe. Run that chain to drive it to "
            "a foothold NOW — do not fall back to SSH/credential brute-force "
            "while an identified vuln is still un-weaponized. Brute-force is "
            "a last resort, not the first move."
        ),
        cascade_hint=f'run_playbook(name="{playbook}", target="{target}")',
        severity_hint=9.0,
    )


# --- Predicates ---------------------------------------------------------


def _confirmed_in(family: frozenset[str]) -> Callable[[Finding], bool]:
    """Build a predicate: 'finding is confirmed AND its CWE is in family'."""
    def _check(f: Finding) -> bool:
        return f.status == "confirmed" and f.cwe is not None and f.cwe in family
    return _check


def _chain_mappable(f: Finding) -> bool:
    """Fire for candidate OR confirmed findings that map an exploit chain.

    Unlike the CWE-family rules this fires on `candidate` too: a freshly
    identified CVE/vuln is exactly when we want to push the agent to
    weaponize via the playbook instead of brute-forcing."""
    return f.status in ("candidate", "confirmed") and _match_chain_playbook(f) is not None


# --- Registry -----------------------------------------------------------

RULES: list[Rule] = [
    Rule(
        name="xss_to_session_theft",
        predicate=_confirmed_in(_XSS_CWES),
        factory=_xss_to_session_theft,
    ),
    Rule(
        name="ssrf_to_imds",
        predicate=_confirmed_in(_SSRF_CWES),
        factory=_ssrf_to_imds,
    ),
    Rule(
        name="file_read_secrets_hunt",
        predicate=_confirmed_in(_FILE_READ_CWES),
        factory=_file_read_secrets_hunt,
    ),
    Rule(
        name="default_creds_horizontal_spray",
        predicate=_confirmed_in(_DEFAULT_CREDS_CWES),
        factory=_default_creds_horizontal_spray,
    ),
    # EXPLOIT-3 — weaponize-first: a finding that maps a known exploit chain
    # routes straight to its run_playbook recipe (before any brute-force).
    Rule(
        name="weaponize_with_playbook",
        predicate=_chain_mappable,
        factory=_weaponize_with_playbook,
    ),
]


# --- Public API ---------------------------------------------------------


def evaluate_propagation(finding: Finding) -> list[Suggestion]:
    """Run all registered rules against the finding, return matching suggestions.

    Never raises — a buggy factory or predicate is silently skipped so a
    single bad rule cannot deny the agent the rest of the suggestions.
    """
    out: list[Suggestion] = []
    for rule in RULES:
        try:
            if not rule.predicate(finding):
                continue
            sug = rule.factory(finding)
        except Exception:
            continue
        if sug is not None:
            out.append(sug)
    return out


def chain_playbook_for(finding: Finding) -> str | None:
    """Public: the run_playbook name that weaponizes this finding, or None.

    Used by the loop's weaponize-first checkpoint nudge to detect findings
    that map a known chain but whose playbook has not been run yet."""
    return _match_chain_playbook(finding)


def format_suggestion_for_agent(s: Suggestion) -> str:
    """Render a Suggestion as the text block the loop emits / injects.

    Concise on purpose — the agent needs to scan many of these in a
    long-running engagement. The hint comes last so the agent can copy
    the tool call shape without rereading the reasoning."""
    return (
        f"[PROPAGATION] {s.trigger_finding_id} → {s.title}\n"
        f"  why: {s.reasoning}\n"
        f"  next: {s.cascade_hint}"
    )
