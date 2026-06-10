# Security Policy

> **Reminder:** BULWARK is offensive tooling.
> Use only against systems you own or have written authorization to
> test. Unauthorized use is illegal in most jurisdictions.

## Reporting a vulnerability

If you discover a security issue **in BULWARK itself** (sandbox
escape, ScopeGuard bypass, AuditLog tampering, credential leak, etc.):

- **Do NOT open a public GitHub issue.**
- Email **hello@getwark.com** with subject line `[BULWARK security]`
  and a description of the issue, reproduction steps, and impact.
- We aim for a first response within **72 hours** and a coordinated fix
  within **90 days** for non-critical issues, or **14 days** for issues
  that compromise the safety boundaries (sandbox escape, scope bypass,
  audit-log forgery).

If you find a vulnerability **in a target system** while running
BULWARK under engagement, that goes through your client's normal
disclosure process — not this one.

## Scope of this policy

In scope:

- The BULWARK CLI (`bulwark run`), Tauri desktop app, FastAPI
  sidecar, library code, and Docker images shipped from this repository
- Bypasses of the four safety layers: ScopeGuard, EgressGuard, CostGuard,
  AuditLog hash chain
- Sandbox escapes from inside the Kali container
- Privilege escalation in the agent process
- Cryptographic weaknesses in the AES-GCM audit log

Out of scope:

- Vulnerabilities in third-party tools (subfinder, nuclei, nmap, etc.)
  shipped inside the Kali image — report those upstream
- Issues that require an attacker to already have access to the operator's
  laptop (we do not protect against local malware)
- Social engineering of the operator
- Issues in deliberately-vulnerable lab containers (Juice Shop, DVWA,
  WebGoat) — those are the targets, not the tool

## Threat model

The defenses are designed to handle:

1. **A misbehaving LLM** — jailbreak, hallucination, going rogue. The agent
   loop, ScopeGuard, blacklist, and iptables egress filter all assume the
   LLM may emit malicious commands.
2. **A compromised target** — the target may try to inject responses that
   manipulate the LLM. Output truncation and structured note-taking
   discipline mitigate this.
3. **Audit trail forgery** — a sophisticated attacker who gains access to
   the engagement directory might try to alter the audit log. The hash
   chain detects modification of any past entry; AES-GCM (when enabled)
   prevents reading the log without the key.

The defenses are **NOT** designed to handle:

- A compromised host operator (root on the machine running BULWARK can
  do anything)
- A compromised Anthropic API key (mitigation: budget caps still cap loss)
- Side-channel attacks on the host

## Safety hard rules

The following are non-negotiable and we treat any bypass as a critical
issue:

- **Never run against unauthorized targets.** ScopeGuard refuses
  out-of-scope commands. iptables enforces it at the network layer.
- **Never expose the operator's real IP.** EgressGuard refuses to start
  without a verified VPN/proxy egress, AND verifies it again from inside
  the container.
- **Never destroy data, never DoS.** The destructive-command blacklist
  has two tiers:
  - **ALWAYS-blocked** (every profile): rm -rf to system dirs, fork
    bombs, dd to disks, mkfs, nc -e reverse shells, curl|sh, eval $(),
    bash <(curl …).
  - **AGGRESSIVE-blocked** (lifted only in `loud` profile): nmap -T4 /
    -T5. The whole point of `loud` is permission to make noise; in
    every other profile these stay blocked.
- **Never retain sensitive data beyond the engagement.** Per-engagement
  isolation: each engagement has its own vault directory; nothing crosses
  between engagements without explicit operator action.

## Acknowledgments

(Hall of fame for security reports, once any have come in.)
