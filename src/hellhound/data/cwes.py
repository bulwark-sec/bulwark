"""CWE library — 20 most-common pentesting bug classes with remediation.

Maps a CWE id (e.g. "CWE-89") to a structured entry. Used by the report
engine to auto-render the remediation section for findings whose
`cwe` field is set.

Coverage: OWASP Top 10 2021 + common API issues. Not exhaustive — when
a finding doesn't match any entry, the report falls back to "See vendor
guidance" placeholder.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class CWEEntry:
    cwe_id: str           # e.g. "CWE-89"
    title: str
    summary: str          # 1-2 sentence description for report context
    remediation: str      # actionable mitigation guidance


_CWE_LIBRARY: dict[str, CWEEntry] = {
    "CWE-22": CWEEntry(
        cwe_id="CWE-22",
        title="Path Traversal",
        summary=(
            "User-supplied path components reach the filesystem unchecked, "
            "allowing access to files outside the intended directory."
        ),
        remediation=(
            "Resolve user-supplied paths via os.path.realpath / pathlib "
            "Path.resolve and verify they remain within the allowed root. "
            "Reject paths containing '..' or absolute references early. "
            "Where possible, replace path inputs with opaque IDs that map "
            "to internal paths server-side."
        ),
    ),
    "CWE-79": CWEEntry(
        cwe_id="CWE-79",
        title="Cross-Site Scripting (XSS)",
        summary=(
            "User input is rendered into HTML/JS without context-appropriate "
            "encoding, letting an attacker inject script that runs in another "
            "user's browser."
        ),
        remediation=(
            "Escape all user-controlled content at output time using a "
            "context-aware encoder (HTML, attribute, JS, URL, CSS). Modern "
            "templating engines do this by default — never wrap output in "
            "the 'safe' / unescaped helper unless the value is provably "
            "trusted. Set Content-Security-Policy with a strict default-src "
            "'self' and disable inline scripts."
        ),
    ),
    "CWE-89": CWEEntry(
        cwe_id="CWE-89",
        title="SQL Injection",
        summary=(
            "User input is concatenated into a SQL query, letting an attacker "
            "alter query structure: extract data, bypass auth, or modify "
            "records."
        ),
        remediation=(
            "Use parameterized queries / prepared statements for every "
            "database call — the user input goes as a parameter, never as "
            "string concatenation. Most ORMs and DB drivers expose this via "
            "placeholders ('?'/':name'/'%s'). For dynamic identifiers (table "
            "names, column names), use an allowlist of valid values instead "
            "of pass-through."
        ),
    ),
    "CWE-78": CWEEntry(
        cwe_id="CWE-78",
        title="OS Command Injection",
        summary=(
            "User input reaches shell execution unchecked, letting an "
            "attacker run arbitrary commands on the server."
        ),
        remediation=(
            "Avoid shelling out to system commands when a library API "
            "exists. When shell is unavoidable, use parameter arrays "
            "(execve-style) instead of shell=True / system() — never "
            "concatenate user input into a shell string. Validate inputs "
            "against an allowlist before execution."
        ),
    ),
    "CWE-94": CWEEntry(
        cwe_id="CWE-94",
        title="Code Injection",
        summary=(
            "User input is interpreted as code (via eval, exec, deserialization, "
            "template engine, etc.), letting an attacker run arbitrary "
            "application-level code."
        ),
        remediation=(
            "Eliminate eval()/exec()/Function() calls on user-controlled "
            "data — there is almost always a safer alternative (JSON parse, "
            "structured data, expression evaluator with whitelist). For "
            "deserialization, use formats without code paths (JSON, msgpack) "
            "instead of pickle / Java native / YAML.load. Sandbox template "
            "engines."
        ),
    ),
    "CWE-200": CWEEntry(
        cwe_id="CWE-200",
        title="Information Disclosure",
        summary=(
            "The application exposes internal information (paths, versions, "
            "stack traces, debug data) that aids attackers in subsequent "
            "exploitation."
        ),
        remediation=(
            "Configure production builds with verbose error messages "
            "disabled — generic 500 to the client, full stack to internal "
            "logs only. Audit response headers and bodies for "
            "X-Powered-By, framework version banners, and debug endpoints; "
            "remove or restrict them. Never expose source maps, .git, .env, "
            "or backup files via the public web root."
        ),
    ),
    "CWE-269": CWEEntry(
        cwe_id="CWE-269",
        title="Improper Privilege Management",
        summary=(
            "A low-privileged user can access functionality reserved for "
            "higher-privileged roles (vertical privilege escalation)."
        ),
        remediation=(
            "Centralize authorization checks in middleware / decorators that "
            "run BEFORE the route handler — never rely on UI-level hiding "
            "or per-handler ad-hoc checks. Define roles/permissions as data "
            "and verify the current user has the required permission for "
            "the resource AND the operation. Add automated tests that hit "
            "admin endpoints as a non-admin user and assert 403."
        ),
    ),
    "CWE-284": CWEEntry(
        cwe_id="CWE-284",
        title="Improper Access Control",
        summary=(
            "A resource is accessible without proper authentication or "
            "authorization checks."
        ),
        remediation=(
            "Make authentication explicit at the route level (decorator / "
            "middleware) and audit every endpoint for the missing check — "
            "do not rely on 'all internal endpoints are protected by "
            "default'. For multi-tenant or per-user resources, enforce "
            "ownership checks (the requesting user owns the resource being "
            "modified)."
        ),
    ),
    "CWE-307": CWEEntry(
        cwe_id="CWE-307",
        title="Improper Restriction of Excessive Authentication Attempts",
        summary=(
            "Login (or other expensive endpoints) accept unlimited attempts "
            "without rate limiting, enabling password brute force."
        ),
        remediation=(
            "Apply rate limiting per IP AND per account at the application "
            "layer (token bucket / sliding window). After N failed attempts "
            "for a given username, introduce exponential delay or "
            "temporary lockout with a CAPTCHA bypass. Notify the account "
            "owner of repeated failures."
        ),
    ),
    "CWE-326": CWEEntry(
        cwe_id="CWE-326",
        title="Inadequate Encryption Strength",
        summary=(
            "Data is protected with weak or deprecated cryptography (DES, MD5, "
            "SHA-1, weak HS256 secret, insecure modes like ECB)."
        ),
        remediation=(
            "Use modern primitives via a high-level library: AES-GCM or "
            "ChaCha20-Poly1305 for symmetric encryption, RSA-OAEP / "
            "EdDSA for asymmetric, Argon2id / scrypt / bcrypt for password "
            "hashing, SHA-256 minimum for general digests. Generate secrets "
            "from a CSPRNG (os.urandom / secrets module) with at least 256 "
            "bits of entropy."
        ),
    ),
    "CWE-352": CWEEntry(
        cwe_id="CWE-352",
        title="Cross-Site Request Forgery (CSRF)",
        summary=(
            "State-changing endpoints accept requests without verifying the "
            "request originated from a legitimate page, letting an attacker "
            "trigger actions in an authenticated user's session."
        ),
        remediation=(
            "Require a synchronizer token (CSRF token) on every state-"
            "changing endpoint, validated server-side and bound to the "
            "session. Set SameSite=Lax (or Strict) on session cookies as "
            "defense-in-depth. For SPA / API workloads, use a custom header "
            "(e.g. X-CSRF-Token) that browsers won't send cross-origin."
        ),
    ),
    "CWE-384": CWEEntry(
        cwe_id="CWE-384",
        title="Session Fixation",
        summary=(
            "The application accepts an attacker-supplied session ID OR fails "
            "to rotate the session ID after authentication, letting an "
            "attacker hijack the post-login session."
        ),
        remediation=(
            "Generate a new session ID on every login (and ideally on "
            "privilege change) and invalidate the old one. Server-side "
            "session storage should be the source of truth — never accept "
            "a session ID set by the client without server-side issuance."
        ),
    ),
    "CWE-400": CWEEntry(
        cwe_id="CWE-400",
        title="Uncontrolled Resource Consumption",
        summary=(
            "An attacker can trigger resource exhaustion (CPU, memory, "
            "connections, disk) via expensive operations the server does "
            "not bound."
        ),
        remediation=(
            "Cap request body size (e.g. 1MB), regex/XML/JSON parsing depth "
            "and breadth, query result-set size, and concurrent connections. "
            "For GraphQL: enforce max query depth + complexity scoring. For "
            "image / file processing: stream-size-limit before allocating "
            "buffers. Apply per-endpoint rate limits."
        ),
    ),
    "CWE-540": CWEEntry(
        cwe_id="CWE-540",
        title="Inclusion of Sensitive Information in Source Code",
        summary=(
            "The web root exposes source code (e.g. /.git/, /.svn/) or "
            "deployment artifacts (backup.sql, .env) that leak business "
            "logic and secrets."
        ),
        remediation=(
            "Configure the web server to deny access to dotfiles and known "
            "VCS / artifact paths (/.git/*, /.svn/*, /.hg/*, /backup*, "
            "/*.sql). Move build artifacts outside the public root. Add a "
            "CI check that fails if any of these paths is reachable from "
            "the production deploy."
        ),
    ),
    "CWE-548": CWEEntry(
        cwe_id="CWE-548",
        title="Exposure of Information Through Directory Listing",
        summary=(
            "The web server returns an HTML index of directory contents "
            "when no default file is present, letting attackers enumerate "
            "files."
        ),
        remediation=(
            "Disable directory indexing in the web server config (Nginx: "
            "`autoindex off`; Apache: `Options -Indexes`; Express: omit "
            "the serve-index middleware). For directories that legitimately "
            "need to be browsed, gate them behind authentication."
        ),
    ),
    "CWE-611": CWEEntry(
        cwe_id="CWE-611",
        title="XML External Entity (XXE)",
        summary=(
            "An XML parser resolves external entity references in user-"
            "supplied XML, allowing file disclosure, SSRF, or denial of "
            "service."
        ),
        remediation=(
            "Disable DTD processing and external entity resolution in the "
            "XML parser (defusedxml in Python; FEATURE_SECURE_PROCESSING in "
            "Java's TransformerFactory; libxml2 LIBXML_NONET / "
            "LIBXML_NOENT off). Prefer JSON for new APIs."
        ),
    ),
    "CWE-639": CWEEntry(
        cwe_id="CWE-639",
        title="Authorization Bypass Through User-Controlled Key (IDOR)",
        summary=(
            "An endpoint takes a resource ID from the request and returns "
            "the resource without verifying the requesting user owns it — "
            "swapping the ID exposes other users' data."
        ),
        remediation=(
            "Every resource-bound endpoint must verify ownership: load the "
            "resource, then check the requesting user has the right to "
            "read/modify it (resource.user_id == request.user.id or via a "
            "role grant). Avoid sequential / guessable IDs; use UUIDs as "
            "defense-in-depth, but never as the primary access-control "
            "mechanism."
        ),
    ),
    "CWE-798": CWEEntry(
        cwe_id="CWE-798",
        title="Use of Hard-coded Credentials",
        summary=(
            "Credentials (DB passwords, API keys, signing keys) are committed "
            "to source / configuration files / Docker images, accessible to "
            "anyone with read access."
        ),
        remediation=(
            "Move secrets to a secrets manager (AWS Secrets Manager, HashiCorp "
            "Vault, GCP Secret Manager) and inject at runtime via env vars "
            "or short-lived tokens. Rotate any secret that has been committed "
            "even briefly. Add a pre-commit hook (gitleaks, trufflehog) that "
            "blocks credential strings."
        ),
    ),
    "CWE-915": CWEEntry(
        cwe_id="CWE-915",
        title="Mass Assignment",
        summary=(
            "An endpoint accepts a request body and binds every field to a "
            "model, letting an attacker set fields the UI doesn't expose "
            "(role=admin, balance=999999, isAdmin=true)."
        ),
        remediation=(
            "Use an explicit allowlist of bindable fields per endpoint "
            "(DTO / serializer with declared fields, ORM strong-parameters, "
            "Pydantic model with extra='ignore'). Never bind the full "
            "request body to an ORM model directly."
        ),
    ),
    "CWE-918": CWEEntry(
        cwe_id="CWE-918",
        title="Server-Side Request Forgery (SSRF)",
        summary=(
            "User-controlled URLs / hostnames are fetched by the server, "
            "letting an attacker reach internal services (cloud metadata, "
            "internal APIs, localhost) through the trusted server."
        ),
        remediation=(
            "Validate URLs against an allowlist before fetching. Block "
            "private IPs (RFC1918, link-local 169.254.0.0/16, loopback) "
            "AND resolve the hostname server-side and verify the resolved "
            "IP is also outside private ranges (DNS rebinding defense). "
            "Fetch through an isolated HTTP client with restricted egress."
        ),
    ),
}


def lookup(cwe_id: str) -> CWEEntry | None:
    """Return the CWE entry, or None if unknown."""
    return _CWE_LIBRARY.get(cwe_id)


def known_cwes() -> list[str]:
    """All CWE ids the library carries entries for."""
    return sorted(_CWE_LIBRARY)
