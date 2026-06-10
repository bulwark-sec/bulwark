"""acl_abuse_cascade — collect BloodHound data + surface ACL attack paths.

Pipeline:
  1. bloodhound-python -u <user> -p <pw> -d <domain> -dc <ip> -c All --zip
     → zips the resulting JSON into /tmp/<timestamp>_bloodhound.zip
  2. Extract the zip, read each *_users.json / *_groups.json / *_computers.json
  3. Walk every object's `Aces` array.
  4. Filter ACEs where:
       - the `RightName` is in HIGH_IMPACT_RIGHTS (GenericAll, WriteDacl,
         ForceChangePassword, AddMember, etc.)
       - AND the target object's display name matches HIGH_VALUE_PATTERNS
         (Domain Admins / Enterprise Admins / Administrators / etc.)
  5. Emit one Finding per attack edge with the (Principal → Target via
     RightName) chain.

Requires authenticated AD creds. Modern Active Directory pentest
workflow has BloodHound at its centre — this cascade automates the
collection + the first-pass triage so the operator doesn't have to
boot the BloodHound web UI just to spot the easy wins.

Args:
  target    — DC IP address.
  domain    — AD domain FQDN.
  username  — authenticated AD user.
  password  — that user's password.
"""
import json
import re
import shlex
from dataclasses import dataclass
from typing import Any, Final

from hellhound.agent.engine_steps import register_step
from hellhound.agent.engine_steps._context import StepContext
from hellhound.agent.engine_steps._finding import EvidenceError, validate_finding
from hellhound.agent.engine_steps._result import StepResult
from hellhound.vault.schema import CommandEvidence, Finding

# Working directory inside the sandbox for the BloodHound collection.
_WORKDIR: Final = "/tmp/hellhound/bloodhound"

# Right names that yield an immediate / nearly-immediate compromise of
# the target principal. See the BloodHound attack-paths documentation
# for the full list — this is the high-confidence subset.
_HIGH_IMPACT_RIGHTS: Final[frozenset[str]] = frozenset({
    "GenericAll",
    "GenericWrite",
    "WriteDacl",
    "WriteOwner",
    "Owns",
    "ForceChangePassword",
    "AllExtendedRights",
    "AddMember",
    "AddKeyCredentialLink",
    "WriteSPN",
    "WriteAccountRestrictions",
})

# Target display-name patterns considered high-value. Match case-insensitively.
_HIGH_VALUE_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"^DOMAIN ADMINS@", re.IGNORECASE),
    re.compile(r"^ENTERPRISE ADMINS@", re.IGNORECASE),
    re.compile(r"^ADMINISTRATORS@", re.IGNORECASE),
    re.compile(r"^DOMAIN CONTROLLERS@", re.IGNORECASE),
    re.compile(r"^SCHEMA ADMINS@", re.IGNORECASE),
    re.compile(r"^BACKUP OPERATORS@", re.IGNORECASE),
    re.compile(r"^ACCOUNT OPERATORS@", re.IGNORECASE),
    re.compile(r"^SERVER OPERATORS@", re.IGNORECASE),
    re.compile(r"^PRINT OPERATORS@", re.IGNORECASE),
)


@dataclass(frozen=True)
class _AttackEdge:
    principal: str       # who holds the right
    principal_type: str  # "User" / "Group" / "Computer"
    target: str          # who the right is over
    target_type: str     # "User" / "Group" / "Computer"
    right: str
    inherited: bool


def _is_high_value(target_name: str) -> bool:
    """Return True if the principal name looks like a high-value AD object."""
    return any(p.match(target_name) for p in _HIGH_VALUE_PATTERNS)


def _extract_attack_edges(
    data: dict[str, Any],
) -> list[_AttackEdge]:
    """Walk one BloodHound JSON file (users.json / groups.json / computers.json)
    and emit AttackEdges for ACEs that grant a high-impact right on a
    high-value target.

    BloodHound 4+ shape:
      { "data": [ { "Properties": {"name": ...}, "Aces": [
          {"PrincipalSID": ..., "PrincipalType": ..., "RightName": ...,
           "IsInherited": bool}
      ] } ] }
    """
    edges: list[_AttackEdge] = []
    items = data.get("data") or []
    if not isinstance(items, list):
        return edges
    for obj in items:
        if not isinstance(obj, dict):
            continue
        props = obj.get("Properties") or {}
        target_name = str(props.get("name") or "").strip()
        if not target_name:
            continue
        # Only consider high-value targets — surfacing every ACE on every
        # user would drown the operator in noise.
        if not _is_high_value(target_name):
            continue
        target_type = _classify_target(obj)
        aces = obj.get("Aces") or []
        if not isinstance(aces, list):
            continue
        for ace in aces:
            if not isinstance(ace, dict):
                continue
            right = str(ace.get("RightName") or "").strip()
            if right not in _HIGH_IMPACT_RIGHTS:
                continue
            principal_sid = str(ace.get("PrincipalSID") or "").strip()
            principal_type = str(ace.get("PrincipalType") or "Unknown").strip()
            # PrincipalSID is the principal's globally-unique ID. We don't
            # cross-reference SIDs to display names here — the operator
            # can pivot via BloodHound's UI for the readable name. We
            # surface the raw SID as `principal` so it's still actionable.
            edges.append(_AttackEdge(
                principal=principal_sid or "<unknown-principal>",
                principal_type=principal_type,
                target=target_name,
                target_type=target_type,
                right=right,
                inherited=bool(ace.get("IsInherited", False)),
            ))
    return edges


def _classify_target(obj: dict[str, Any]) -> str:
    """Heuristic: BloodHound objects carry an ObjectIdentifier and category;
    fall back to inspecting Properties.objecttype when category is missing."""
    cat = str(obj.get("category") or "").strip()
    if cat:
        return cat.capitalize()
    props = obj.get("Properties") or {}
    return str(props.get("objecttype") or "Unknown")


@register_step(
    name="acl_abuse_cascade",
    description=(
        "Run bloodhound-python to collect AD ACL data, then surface "
        "high-impact ACEs (GenericAll / WriteDacl / ForceChangePassword / "
        "AddMember / etc.) granted on high-value targets (Domain Admins, "
        "Enterprise Admins, etc.) — one Finding per actionable attack "
        "edge. Requires authenticated AD creds. "
        "Args: target (DC IP), domain (FQDN), username, password."
    ),
    input_schema={
        "type": "object",
        "properties": {
            "target":   {"type": "string", "description": "DC IP address"},
            "domain":   {"type": "string", "description": "AD domain FQDN"},
            "username": {"type": "string", "description": "Valid AD account"},
            "password": {"type": "string", "description": "Password for username"},
        },
        "required": ["target", "domain", "username", "password"],
    },
    default_timeout_s=600,
)
def step_acl_abuse_cascade(ctx: StepContext) -> StepResult:
    target = str(ctx.args.get("target", "")).strip()
    domain = str(ctx.args.get("domain", "")).strip()
    user = str(ctx.args.get("username", "")).strip()
    pw = str(ctx.args.get("password", "")).strip()
    if not target or not domain or not user or not pw:
        return StepResult(
            passed=False,
            message="target, domain, username, password all required",
        )

    # M1 — collect.
    setup_cmd = f"mkdir -p {shlex.quote(_WORKDIR)} && cd {shlex.quote(_WORKDIR)}"
    ctx.exec(setup_cmd, timeout=15)
    bh_cmd = (
        f"cd {shlex.quote(_WORKDIR)} && "
        f"bloodhound-python -u {shlex.quote(user)} -p {shlex.quote(pw)} "
        f"-d {shlex.quote(domain)} -dc {shlex.quote(target)} "
        f"-c All --zip 2>&1"
    )
    bh_out = ctx.exec(bh_cmd, timeout=420).stdout or ""

    # The collector prints "Done in NNs" on success; if not present,
    # treat as failure.
    if "Done in" not in bh_out and "Done " not in bh_out:
        return StepResult(
            passed=False,
            message=(
                "bloodhound-python did not report completion. Check creds, "
                "DC LDAP reachability (389/636), and that bloodhound-python "
                "is installed in the sandbox."
            ),
            next_hint=(
                "Fallback: use crackmapexec ldap --get-desc-users / "
                "ldapdomaindump for partial ACL data."
            ),
        )

    # M2 — read every JSON inside the produced zip.
    # We bash out the zip listing + content to keep the parser stdlib-only.
    list_cmd = (
        f"ls {shlex.quote(_WORKDIR)}/*.zip 2>/dev/null | tail -1"
    )
    zip_path = (ctx.exec(list_cmd, timeout=10).stdout or "").strip()
    if not zip_path:
        return StepResult(
            passed=False,
            message="bloodhound-python finished but no .zip produced",
        )

    unzip_cmd = (
        f"unzip -o {shlex.quote(zip_path)} -d {shlex.quote(_WORKDIR)} 2>&1 | "
        f"head -50"
    )
    ctx.exec(unzip_cmd, timeout=30)

    edges: list[_AttackEdge] = []
    for kind in ("users", "groups", "computers"):
        cat_cmd = (
            f"cat {shlex.quote(_WORKDIR)}/*_{kind}.json 2>/dev/null || true"
        )
        content = ctx.exec(cat_cmd, timeout=30).stdout or ""
        if not content.strip():
            continue
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            continue
        edges.extend(_extract_attack_edges(data))

    if not edges:
        return StepResult(
            passed=False,
            message=(
                "BloodHound collection complete but no high-impact ACEs "
                "targeting high-value objects were found. The domain is "
                "well-hardened on the ACL front; pivot to Kerberoast / "
                "ASREProast / ADCS for other vectors."
            ),
            next_hint="run kerberoast_cascade or asreproast_cascade next",
        )

    # M3 — one Finding per attack edge.
    first_id: str | None = None
    emitted = 0
    for edge in edges:
        fid = ctx.vault.next_finding_id()
        # The confirmation is a BloodHound/LDAP result, not an HTTP response —
        # its proof is the collector's parsed ACE, carried as CommandEvidence
        # with the actual edge captured in `output_excerpt`. Run it through the
        # same evidence-discipline bar as a human/LLM write: if an edge somehow
        # produced no reproducible excerpt (e.g. empty principal/target fields),
        # skip it rather than rubber-stamping a confirmed finding that can't
        # prove itself.
        try:
            finding = validate_finding(Finding(
                id=fid,
                title=(
                    f"AD ACL abuse: {edge.principal_type} → "
                    f"{edge.right} on {edge.target}"
                ),
                host=target, port=389,  # LDAP
                cvss=8.8,
                cwe="CWE-269",  # Improper Privilege Management
                cvss_vector="AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
                status="confirmed",
                evidence=[CommandEvidence(
                    cmd="bloodhound-python -u <user> -p <pw-redacted> -d <dom> -c All",
                    output_excerpt=(
                        f"{edge.principal_type} {edge.principal} has "
                        f"{edge.right} on {edge.target_type} {edge.target} "
                        f"(inherited={edge.inherited})"
                    ),
                )],
            ))
        except EvidenceError:
            continue
        first_id = first_id or fid
        emitted += 1
        right_slug = re.sub(r"[^a-z0-9]+", "-", edge.right.lower()).strip("-")
        target_slug = re.sub(r"[^a-z0-9@.]+", "-", edge.target.lower()).strip("-")[:40]
        ctx.vault.write_note(
            path=f"findings/{fid}-acl-{right_slug}-{target_slug}.md",
            model=finding,
            body=(
                f"# {finding.title}\n\n"
                f"`{edge.principal}` ({edge.principal_type}) holds the "
                f"`{edge.right}` permission on `{edge.target}` "
                f"({edge.target_type}). Inherited: `{edge.inherited}`.\n\n"
                f"## Exploit hint\n\n"
                f"Take control of `{edge.principal}` (if it's a user, "
                f"crack/reset their password; if a computer, compromise "
                f"that host) and use the right to escalate. Standard plays:\n\n"
                f"- `GenericAll` / `GenericWrite` → ShadowCredentials or "
                f"Kerberos delegation abuse\n"
                f"- `WriteDacl` / `WriteOwner` → re-grant yourself any right\n"
                f"- `ForceChangePassword` → reset the target's password\n"
                f"- `AddMember` (on a Group) → add yourself to the group\n"
            ),
        )

    if emitted == 0:
        return StepResult(
            passed=False,
            message=(
                f"{len(edges)} high-impact ACEs matched, but none carried a "
                "reproducible evidence excerpt — refusing to write confirmed "
                "findings without proof. Re-run the BloodHound collection."
            ),
            next_hint="re-run acl_abuse_cascade or inspect the raw zip in /tmp",
        )

    return StepResult(
        passed=True,
        finding_id=first_id,
        message=f"{emitted} ACL attack edges surfaced on {domain}",
        next_hint=(
            "Pivot via the highest-CVSS edge in the list. Cracking a user "
            "principal's password is usually the lowest-effort first step."
        ),
    )
