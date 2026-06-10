"""LLM-facing tool schemas.

Pure schema data + the dynamic factory, split out of agent/tools.py (which
had grown into a god-file). TOOL_SCHEMAS is the canonical static registry;
tool_schemas() appends the engine-step schemas registered via @register_step.
"""
import hellhound.agent.engine_steps as _engine_steps_mod
from hellhound.agent.playbooks import list_playbooks
from hellhound.llm import ToolSchema

# Single source of truth for the run_playbook enum + description. Derived from
# the playbook registry so the tool can NEVER drift out of sync with the
# playbooks that actually exist — the stale hand-maintained enum hid 5 of 10
# weaponization playbooks (lfi_exploit, creds_harvest, confirm_command_injection,
# ad_compromise, target_enum) from the agent.
_PLAYBOOK_NAMES = list_playbooks()

TOOL_SCHEMAS: list[ToolSchema] = [
    ToolSchema(
        name="execute",
        description=(
            "Execute a shell command in the hardened Kali sandbox. "
            "Output is truncated head/tail at ~50KB. "
            "ScopeGuard validates the command before execution. "
            "Returns: exit_code + truncation flag + stdout."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "cmd": {"type": "string", "description": "Shell command to execute."},
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Max execution time in seconds. Default 300.",
                },
            },
            "required": ["cmd"],
        },
    ),
    ToolSchema(
        name="read_note",
        description="Read a vault note by relative path. Returns the raw text.",
        input_schema={
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    ),
    ToolSchema(
        name="write_note",
        description=(
            "Create or overwrite a vault note. The frontmatter must validate "
            "against the chosen kind's pydantic schema. For findings, the "
            "`evidence` field is a LIST of structured entries:\n"
            "  {kind: 'http_request', method, url, status, excerpt}\n"
            "  {kind: 'command', cmd, output_excerpt}\n"
            "  {kind: 'observation', text}\n"
            "Use multiple entries to corroborate a finding. Optional fields "
            "for findings: `cwe` (e.g. 'CWE-89' — auto-renders the matching "
            "remediation in the report), `cvss_vector` (e.g. 'AV:N/AC:L/"
            "PR:N/UI:N/S:U/C:H/I:H/A:H'). The system prompt lists the CWEs "
            "the library covers."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Relative path within vault, e.g. 'findings/F-001.md'.",
                },
                "kind": {
                    "type": "string",
                    "enum": ["finding", "host", "service", "credential", "raw"],
                },
                "frontmatter": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["path", "kind", "body"],
        },
    ),
    ToolSchema(
        name="update_note",
        description=(
            "Update an existing vault note. Merge frontmatter_patch into existing "
            "frontmatter (re-validated), and optionally replace the body. Raises "
            "if the note does not exist (use write_note to create)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "kind": {
                    "type": "string",
                    "enum": ["finding", "host", "service", "credential"],
                },
                "frontmatter_patch": {"type": "object"},
                "body": {"type": "string"},
            },
            "required": ["path", "kind"],
        },
    ),
    ToolSchema(
        name="list_notes",
        description="List vault notes under a subdirectory (or the whole vault).",
        input_schema={
            "type": "object",
            "properties": {"subdir": {"type": "string"}},
        },
    ),
    ToolSchema(
        name="search_vault",
        description="Substring search across all vault notes (case-insensitive).",
        input_schema={
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
    ),
    ToolSchema(
        name="vault_summary",
        description=(
            "Compact JSON snapshot of the vault: counts per kind, top findings "
            "by CVSS, host inventory. Cheap to call (1 tool call vs N list_notes "
            "+ N read_notes). Call this at the START of every run to recover "
            "prior state — there may be hosts/services from a resumed engagement."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    ToolSchema(
        name="register_vhost",
        description=(
            "Register a virtual-host name that resolves to an in-scope IP "
            "(HTB-style: 'devarea.htb' for 10.129.244.208). Once registered, "
            "the scope guard treats the hostname as authorized so you can use "
            "it in curl --resolve / Host: headers / nuclei -u without 1 scope "
            "violation per request. The observed_ip MUST already be in scope; "
            "the call no-ops otherwise. Use this immediately after discovering "
            "a vhost (Host header probe, TLS SAN, HTTP redirect, etc.)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "hostname": {
                    "type": "string",
                    "description": "The vhost FQDN to authorize (e.g. 'devarea.htb').",
                },
                "observed_ip": {
                    "type": "string",
                    "description": "The in-scope IP that hostname resolves to.",
                },
            },
            "required": ["hostname", "observed_ip"],
        },
    ),
    ToolSchema(
        name="recall",
        description=(
            "Structured search across vault notes, optionally filtered to one "
            "kind (finding / host / service / credential / raw). Returns a list "
            "of (path, snippet) for matches. Use this instead of multiple "
            "list_notes + read_notes when looking for prior knowledge about a "
            "host, service, finding, or topic."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Substring to match (case-insensitive).",
                },
                "kind": {
                    "type": "string",
                    "enum": ["finding", "host", "service", "credential", "raw", "any"],
                    "description": "Restrict search to one vault subdirectory. 'any' (default) searches the whole vault.",
                },
            },
            "required": ["query"],
        },
    ),
    ToolSchema(
        name="memory_write",
        description=(
            "Record a structured fact in the engagement's machine-queryable "
            "memory (SQLite) — complements write_note (markdown is for the "
            "report; this is for querying). Tables + columns: "
            "hosts(ip, hostname, os, status); "
            "services(host_ip OR host_id, port, protocol, service, version, "
            "banner, fingerprint); "
            "credentials(username, secret, kind, source); "
            "hypotheses(description, status, evidence). Upserts on the natural "
            "key (host ip / host+port / username+secret+kind). Log every host, "
            "service, and credential you confirm so you can later query which "
            "creds you have NOT yet tried against which services."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "table": {
                    "type": "string",
                    "enum": ["hosts", "services", "credentials", "hypotheses"],
                },
                "data": {
                    "type": "object",
                    "description": "column→value map (see the table columns above).",
                },
            },
            "required": ["table", "data"],
        },
    ),
    ToolSchema(
        name="memory_query",
        description=(
            "Run a READ-ONLY SQL SELECT over the structured memory. Schema: "
            "hosts(id,ip,hostname,os,status); "
            "services(id,host_id,port,protocol,service,version,banner,fingerprint); "
            "credentials(id,username,secret,kind,source); "
            "credential_matrix(credential_id,service_id,status,tried_at); "
            "hypotheses(id,description,status,evidence). KEY USE — find the "
            "credential/service pairs you have NOT tried yet:\n"
            "SELECT c.id cred, c.username, c.secret, s.id svc, h.ip, s.port "
            "FROM credentials c CROSS JOIN services s "
            "JOIN hosts h ON h.id=s.host_id "
            "LEFT JOIN credential_matrix m ON m.credential_id=c.id "
            "AND m.service_id=s.id WHERE m.status IS NULL OR m.status='untested'. "
            "SELECT/WITH only — no writes."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "A single SELECT/WITH query."},
            },
            "required": ["sql"],
        },
    ),
    ToolSchema(
        name="cve_lookup",
        description=(
            "Look up known CVEs for a fingerprinted component + version. "
            "Returns severity-ranked entries with PoC pointers. The catalog is "
            "OFFLINE — bundled with BULWARK, no network call. Coverage is "
            "intentionally curated (not exhaustive): well-known impactful CVEs "
            "for common OSS components. Call this when you've fingerprinted a "
            "version banner / Server header / package.json line and want to "
            "know what to test."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "component": {
                    "type": "string",
                    "description": "Component name. Aliases supported: e.g. "
                                   "'express'/'expressjs', 'apache'/'httpd', "
                                   "'ssh'/'sshd'. Case-insensitive.",
                },
                "version": {
                    "type": "string",
                    "description": "Version string in semver-ish format. e.g. "
                                   "'4.17.1', '2.4.49', '9.7p1'.",
                },
            },
            "required": ["component", "version"],
        },
    ),
    ToolSchema(
        name="run_playbook",
        description=(
            "Return a structured exploit checklist for a known vulnerability "
            "class / CVE chain. The agent reads the steps and executes each "
            "using existing tools/cascades. Replaces opportunism with "
            "systematic weaponization — prefer this over hand-rolling or "
            "brute-forcing when a matching playbook exists. Available: "
            + ", ".join(_PLAYBOOK_NAMES) + "."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "enum": _PLAYBOOK_NAMES,
                },
                "target": {
                    "type": "string",
                    "description": "URL or host the playbook applies to. "
                                   "Substituted into each step's description.",
                },
            },
            "required": ["name", "target"],
        },
    ),
    ToolSchema(
        name="recon",
        description=(
            "Run a profile-aware recon command. Higher-level than `execute` — "
            "you pick the INTENT (what you want to learn) and the system picks "
            "the right tool + flags for the active stealth profile. Loud bumps "
            "nmap to -T4 and lets subfinder run active brute force; paranoid "
            "switches subfinder to passive sources only and slows nuclei to "
            "1 RPS. Use this for routine recon; fall back to `execute` only "
            "when you need a flag the wrapper doesn't expose."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "intent": {
                    "type": "string",
                    "enum": ["subdomain_enum", "port_scan", "http_probe", "nuclei_scan"],
                    "description": "Recon intent. The wrapper picks the tool: "
                                   "subfinder / nmap / curl-impersonate or httpx / nuclei.",
                },
                "target": {
                    "type": "string",
                    "description": "Domain or IP. Validated through ScopeGuard.",
                },
            },
            "required": ["intent", "target"],
        },
    ),
    ToolSchema(
        name="http",
        description=(
            "Send a single HTTP request and get back a STRUCTURED response: "
            "{status, headers, body_preview, elapsed_ms, body_truncated, "
            "body_total_bytes}. Replaces ad-hoc curl invocations. Body is "
            "capped at 3000 chars for the LLM context — set body_truncated "
            "to know if more existed. Validates the URL via ScopeGuard before "
            "sending. Use this for HTTP probes; use `execute` only when you "
            "need pipes / scripting / a different protocol."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"],
                    "description": "HTTP method. Default GET.",
                },
                "url": {
                    "type": "string",
                    "description": "Full URL including scheme. Host must be in scope.",
                },
                "headers": {
                    "type": "object",
                    "description": "Header name → value. e.g. {'User-Agent': 'X'}.",
                    "additionalProperties": {"type": "string"},
                },
                "body": {
                    "type": "string",
                    "description": "Request body (for POST/PUT/PATCH).",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "description": "Per-request timeout. Default 10.",
                },
                "use_session": {
                    "type": "boolean",
                    "description": "If true, send the cookie jar populated "
                                   "by a prior `login` call AND write back "
                                   "any Set-Cookie response headers (handles "
                                   "cookie rotation). Use to test "
                                   "authenticated endpoints.",
                },
                "follow_redirects": {
                    "type": "boolean",
                    "description": "If true, follow 30x redirects (curl "
                                   "--location). The returned response is "
                                   "the FINAL hop. Default false — many "
                                   "auth flows need to inspect the 30x.",
                },
            },
            "required": ["url"],
        },
    ),
    ToolSchema(
        name="browser",
        description=(
            "Drive a headless Chromium (Playwright) inside the sandbox — "
            "for findings that only surface in a real DOM context: "
            "SPA-rendered pages, dynamic auth flows with CSRF tokens "
            "baked into JS, DOM XSS, post-login JS-bundled secrets. "
            "Six sub-operations selected via `op`. Each call writes "
            "stdout JSON shaped {ok, op, url, console_log, network_log, "
            "...op-specific}. The browser's cookies / localStorage "
            "persist across calls via `session` (default 'default').\n\n"
            "Ops + required args:\n"
            "  navigate(url)               → status, html (≤64KB), cookies\n"
            "  screenshot(url, full_page?) → png_base64\n"
            "  evaluate(url, script)       → result (JSON-serialised)\n"
            "  intercept_xhr(url, pattern) → matched XHRs (method+url+headers+body)\n"
            "  fill_login(url, selector_user, selector_pass, username, password,\n"
            "             submit_selector?) → final_url, cookies, session_storage, html\n"
            "  dom_xss_probe(url, param, payload) → fired (bool), fired_token\n\n"
            "Every URL passes through ScopeGuard. Egress is still gated "
            "by the container's iptables filter."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "op": {
                    "type": "string",
                    "enum": [
                        "navigate", "screenshot", "evaluate",
                        "intercept_xhr", "fill_login", "dom_xss_probe",
                    ],
                },
                "url": {"type": "string", "description": "Target URL (scope-checked)."},
                "session": {
                    "type": "string",
                    "description": (
                        "Optional session id; cookies + localStorage "
                        "persist per-session via a Chromium user-data-dir. "
                        "Default 'default'."
                    ),
                },
                "wait_until": {
                    "type": "string",
                    "enum": ["load", "domcontentloaded", "networkidle", "commit"],
                    "description": "navigate() — defaults to 'load'.",
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "Per-operation timeout in ms. Default 15000.",
                },
                "full_page": {
                    "type": "boolean",
                    "description": "screenshot() — capture the full scrollable page.",
                },
                "script": {
                    "type": "string",
                    "description": "evaluate() — JS expression or arrow-function source.",
                },
                "pattern": {
                    "type": "string",
                    "description": "intercept_xhr() — JS regex (string form) for matching request URLs.",
                },
                "selector_user": {
                    "type": "string",
                    "description": "fill_login() — CSS selector for the username input.",
                },
                "selector_pass": {
                    "type": "string",
                    "description": "fill_login() — CSS selector for the password input.",
                },
                "username": {
                    "type": "string",
                    "description": "fill_login() — username value to fill.",
                },
                "password": {
                    "type": "string",
                    "description": "fill_login() — password value to fill.",
                },
                "submit_selector": {
                    "type": "string",
                    "description": (
                        "fill_login() — submit-button selector. "
                        "Defaults to 'button[type=submit], input[type=submit]'."
                    ),
                },
                "param": {
                    "type": "string",
                    "description": "dom_xss_probe() — query parameter to inject the payload into.",
                },
                "payload": {
                    "type": "string",
                    "description": (
                        "dom_xss_probe() — HTML/JS payload. Use {{TOKEN}} "
                        "where the cascade should substitute its unique "
                        "probe token; if omitted from your payload the "
                        "controller falls back to a stock <svg onload> sentinel."
                    ),
                },
            },
            "required": ["op", "url"],
        },
    ),
    ToolSchema(
        name="login",
        description=(
            "POST credentials to a login endpoint and persist the response "
            "Set-Cookie headers in a session jar. Subsequent http() calls "
            "with use_session=true will send those cookies. Use this to "
            "establish an authenticated session before probing protected "
            "endpoints (IDOR, broken auth, privilege escalation)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {
                    "type": "string",
                    "enum": ["POST", "GET"],
                    "description": "Default POST.",
                },
                "body": {
                    "type": "string",
                    "description": "Request body. JSON or form-urlencoded "
                                   "depending on Content-Type header.",
                },
                "headers": {
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "timeout_seconds": {"type": "integer"},
            },
            "required": ["url"],
        },
    ),
    ToolSchema(
        name="logout",
        description=(
            "Drop the session cookie jar. Use this before re-logging in as "
            "a different user, or to ensure a fresh probe is unauthenticated."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    ToolSchema(
        name="sqlmap_run",
        description=(
            "Run sqlmap against a URL parameter to confirm SQL injection. "
            "Output parsed: {vulnerable, parameter, technique, payload, "
            "db_type, raw_excerpt}. Use level=1, risk=1 (defaults) for safe "
            "discovery; bump to level=3, risk=2 only after manual confirmation "
            "of vulnerability and operator authorization. Authenticated targets: "
            "supply `cookie` from a prior login response."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {
                    "type": "string",
                    "description": "Full URL with the parameter to test, e.g. "
                                   "'http://target/search?q=test'.",
                },
                "data": {
                    "type": "string",
                    "description": "POST body (form-urlencoded). Triggers POST.",
                },
                "cookie": {
                    "type": "string",
                    "description": "Session cookie header value. e.g. 'session=abc'.",
                },
                "level": {
                    "type": "integer",
                    "description": "Test depth 1-5. Default 1 (safest).",
                },
                "risk": {
                    "type": "integer",
                    "description": "Risk level 1-3. Default 1 (no destructive payloads).",
                },
            },
            "required": ["url"],
        },
    ),
    ToolSchema(
        name="dir_brute",
        description=(
            "Discover hidden paths on a web server via ffuf. Returns "
            "structured hits: [{path, status, size}, ...] filtered to "
            "interesting status codes (200/301/302/401/403). Use this to "
            "find /admin, /api/v1/internal, /.git, /backup/ etc. that "
            "aren't linked from the index page."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "target": {
                    "type": "string",
                    "description": "Base URL, e.g. 'http://172.18.0.2:3000'. "
                                   "FUZZ replaces the path portion.",
                },
                "wordlist_path": {
                    "type": "string",
                    "description": "Absolute path inside the sandbox. Default "
                                   "is dirsearch's dicc.txt (~10K entries).",
                },
                "extensions": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "File extensions to append, e.g. "
                                   "['php', 'asp', 'bak']. Empty = no suffix.",
                },
                "threads": {
                    "type": "integer",
                    "description": "Concurrency. Default 10. paranoid profile "
                                   "should drop to 1.",
                },
            },
            "required": ["target"],
        },
    ),
    ToolSchema(
        name="hydra_brute",
        description=(
            "Brute-force a service login with a small wordlist. Strictly "
            "capped — default max_attempts=10 to avoid account lockout. The "
            "system prompt's 'do not lock accounts' rule is enforced by this "
            "cap; the operator must explicitly bump max_attempts to push it. "
            "Returns {credentials_found: [{user, pass, service}], attempts}."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Host or IP."},
                "service": {
                    "type": "string",
                    "description": "Hydra service name: ssh, ftp, smtp, "
                                   "http-post-form, http-get, smb, etc.",
                },
                "userlist": {
                    "type": "string",
                    "description": "Comma-separated usernames OR absolute path "
                                   "to a file in the sandbox.",
                },
                "passlist": {
                    "type": "string",
                    "description": "Comma-separated passwords OR absolute path.",
                },
                "max_attempts": {
                    "type": "integer",
                    "description": "Hard cap — Hydra stops after N total attempts. "
                                   "Default 10. Must be ≤50.",
                },
                "form_path": {
                    "type": "string",
                    "description": "Required for http-post-form: e.g. "
                                   "'/login:user=^USER^&pass=^PASS^:F=invalid'.",
                },
            },
            "required": ["target", "service", "userlist", "passlist"],
        },
    ),
    ToolSchema(
        name="auth_state_compare",
        description=(
            "Fetch a URL twice — once with the stored session, once without "
            "— and return a structured diff: status, body size, headers. Use "
            "this to detect IDOR / broken access control: if the unauth "
            "request returns 200 with similar body size to the auth one, "
            "the endpoint is leaking data without authentication."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "method": {
                    "type": "string",
                    "enum": ["GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS"],
                    "description": "Default GET.",
                },
            },
            "required": ["url"],
        },
    ),
    ToolSchema(
        name="jwt_inspect",
        description=(
            "Decode a JWT (header + payload) without verifying its signature, "
            "and surface weakness hints (none alg, weak HS secret, kid traversal, "
            "jku spoofing, missing exp). Use this BEFORE jwt_forge to decide "
            "which strategy to attempt. Returns: {header, payload, "
            "signature_b64, weakness_hints}."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "token": {"type": "string", "description": "JWT to inspect."},
            },
            "required": ["token"],
        },
    ),
    ToolSchema(
        name="jwt_forge",
        description=(
            "Forge a JWT from an existing one. Strategies: "
            "alg='none' strips signature; "
            "alg='HS256/384/512' + secret re-signs with weak/known HMAC secret; "
            "alg='HS256' + key_pem performs HS-RS confusion (feeds RS pubkey as HMAC secret). "
            "Use payload_patches to overwrite claims (e.g. {role:'admin'}). "
            "Feed the returned token back via http(headers={Authorization: 'Bearer <forged>'})."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "token": {"type": "string"},
                "alg": {"type": "string", "description": "'none' | 'HS256' | 'HS384' | 'HS512'"},
                "payload_patches": {"type": "object", "description": "Claims to merge over original."},
                "secret": {"type": "string", "description": "HMAC secret (HS* only)."},
                "key_pem": {"type": "string", "description": "RSA pubkey PEM (HS-RS confusion)."},
            },
            "required": ["token", "alg"],
        },
    ),
    ToolSchema(
        name="crack_hash",
        description=(
            "Crack a hash via wordlist. Supports md5/sha1/sha256/sha512 "
            "(fast, pure Python) and bcrypt (slower, optional). "
            "If hash_type is omitted it is auto-identified by length+charset. "
            "If wordlist is omitted, defaults to /tmp/hellhound/wordlists/rockyou-mini.txt "
            "(seeded by BULWARK at engagement start). Returns: "
            "{cracked, plaintext, hash_type, candidates_tried, elapsed_s, error}."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "hash_value": {"type": "string"},
                "hash_type": {
                    "type": "string",
                    "description": "'md5'|'sha1'|'sha256'|'sha512'|'bcrypt'. Omit to auto-identify.",
                },
                "wordlist": {
                    "type": "string",
                    "description": "Path to wordlist. Default: /tmp/hellhound/wordlists/rockyou-mini.txt",
                },
                "max_seconds": {"type": "integer", "description": "Default 30."},
            },
            "required": ["hash_value"],
        },
    ),
    ToolSchema(
        name="upload_file",
        description=(
            "Upload a file to a multipart endpoint with MIME-bypass strategies. "
            "Strategies: 'match' (baseline), 'image_polyglot' (GIF89a prefix, "
            "good for image-only filters), 'null_byte' (shell.php\\x00.jpg, "
            "legacy PHP/CGI), 'double_ext' (shell.jpg.php, last-ext checks). "
            "Returns: status, body_preview, file_url_hint, strategy used, "
            "filename_sent, content_type_sent. ScopeGuard validates the URL "
            "the same way http() does."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "url": {"type": "string"},
                "content": {"type": "string", "description": "File body. Strings are UTF-8."},
                "filename": {"type": "string"},
                "field_name": {"type": "string", "description": "Form field name. Default 'file'."},
                "mime_strategy": {
                    "type": "string",
                    "description": "match|image_polyglot|null_byte|double_ext",
                },
                "cookies": {"type": "object"},
                "headers": {"type": "object"},
            },
            "required": ["url", "content", "filename"],
        },
    ),
    ToolSchema(
        name="target_shell",
        description=(
            "Manage stateful PTY shell sessions ON THE TARGET (post-foothold). "
            "Unlike execute() which runs one-shot in the sandbox, target_shell "
            "preserves cwd/env/exports across calls. Actions: "
            "'spawn' (open new session, returns session_id), "
            "'run' (run cmd in named session, returns output+cwd+session_id), "
            "'close' (terminate session), "
            "'list' (return all active sessions). "
            "spawn_via: 'exec' (local bash in sandbox); pass an active "
            "listener_id (e.g. 'L-abc123' from reverse_listener start) to "
            "BRIDGE a captured reverse-shell into a session — session_id "
            "will equal the listener_id. Or 'ssh user@host -i /key' (SSH "
            "spawn — requires the key already on disk in sandbox). "
            "Canonical RCE chain: reverse_listener(start) → trigger payload "
            "on target → reverse_listener(poll) shows 'Connection from' → "
            "target_shell(spawn, spawn_via=<listener_id>) → "
            "target_shell(run, session_id=<listener_id>, cmd='id')."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "spawn | run | close | list"},
                "session_id": {"type": "string"},
                "cmd": {"type": "string", "description": "Command to run (action=run) or shell to spawn (action=spawn)."},
                "spawn_via": {"type": "string", "description": "exec | <listener_id> | <ssh-cmd>"},
                "timeout_seconds": {"type": "integer", "description": "Default 30."},
            },
            "required": ["action"],
        },
    ),
    ToolSchema(
        name="reverse_listener",
        description=(
            "Manage ncat reverse-shell listeners inside the sandbox. The agent "
            "uses this to receive shells from upload+trigger / payload chains. "
            "Actions: 'start' (returns listener_id + port), 'poll' (returns new "
            "buffered output since last poll), 'stop', 'list'. "
            "BLOCKED in stealth/paranoid profiles (binds a port = inherently noisy)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "start | poll | stop | list"},
                "listener_id": {"type": "string"},
                "port": {"type": "integer", "description": "Optional explicit port; default auto-allocate from 4444-4499."},
            },
            "required": ["action"],
        },
    ),
    ToolSchema(
        name="payload_gen",
        description=(
            "Generate a properly-escaped reverse / bind / webshell payload for "
            "a given shell type (bash, python, php, perl, jsp, ps1, busybox). "
            "Returns the raw payload string ready for upload_file or for embedding "
            "in an HTTP request. Pure string generation, no I/O — runs in any profile."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "description": "reverse_shell | bind_shell | webshell"},
                "shell": {"type": "string", "description": "bash | python | php | perl | jsp | ps1 | busybox"},
                "lhost": {"type": "string"},
                "lport": {"type": "integer"},
            },
            "required": ["kind", "shell", "lhost", "lport"],
        },
    ),
    ToolSchema(
        name="pivot",
        description=(
            "Set up a SOCKS5 proxy through a foothold session for routing "
            "subsequent http() / exec() into an internal CIDR. "
            "target_cidr MUST be a subset of the engagement scope.ips — "
            "out-of-scope CIDRs are refused (security gate). "
            "Actions: start (returns pivot_id + socks_port), stop, list. "
            "BLOCKED in stealth/paranoid (outbound SSH from sandbox is loud)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "action": {"type": "string"},
                "pivot_id": {"type": "string"},
                "via_session": {"type": "string", "description": "An existing target_shell session_id."},
                "target_cidr": {"type": "string", "description": "e.g. '10.0.0.0/24'."},
                "mode": {"type": "string", "description": "ssh-dynamic (chisel deferred to v3.7)."},
            },
            "required": ["action"],
        },
    ),
    ToolSchema(
        name="recall_past_attacks",
        description=(
            "Find past engagements whose tech stack overlaps with the current "
            "target's. Returns up to `limit` chains the agent's past selves "
            "successfully ran. Use early in recon — once you've fingerprinted "
            "the target's stack, this tells you what worked before. "
            "Args: tech_stack (list[str]), limit (int, default 3)."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "tech_stack": {"type": "array", "items": {"type": "string"}},
                "limit": {"type": "integer", "description": "Max matches; default 3, max 10."},
            },
            "required": ["tech_stack"],
        },
    ),
    ToolSchema(
        name="graph_summary",
        description=(
            "Read the live offensive attack graph — the engagement's hosts, "
            "services, findings and credentials folded into nodes + edges, "
            "PLUS any hypotheses and attack-paths you or the operator have "
            "authored. Returns a compact brief grouped by kind, listing each "
            "node's id (e.g. `host:api.acme.com`, `svc:api.acme.com:443`, "
            "`find:F-001`, `hyp:1`) so you can reference them in `graph_add`. "
            "Call this to orient before planning your next move, and again "
            "after writing findings to see how the surface changed. No args."
        ),
        input_schema={"type": "object", "properties": {}},
    ),
    ToolSchema(
        name="graph_add",
        description=(
            "Author the attack graph back — record your reasoning so it shows "
            "on the operator's live canvas and survives into your future "
            "context. Two kinds:\n"
            "  kind='hypothesis' — a forward-looking idea or suspected path. "
            "Requires `label` (short title); optional `note` (detail) and "
            "`attach_to` (an existing node id this stems from, e.g. a finding "
            "id).\n"
            "  kind='path' — an attack-path edge between two EXISTING node "
            "ids. Requires `from` and `to`; optional `note` (why). "
            "Get valid ids from graph_summary first."
        ),
        input_schema={
            "type": "object",
            "properties": {
                "kind": {"type": "string", "enum": ["hypothesis", "path"]},
                "label": {"type": "string", "description": "Hypothesis title (kind=hypothesis)."},
                "note": {"type": "string", "description": "Optional detail / rationale."},
                "attach_to": {
                    "type": "string",
                    "description": "Existing node id the hypothesis stems from (kind=hypothesis).",
                },
                "from": {"type": "string", "description": "Source node id (kind=path)."},
                "to": {"type": "string", "description": "Target node id (kind=path)."},
            },
            "required": ["kind"],
        },
    ),
]


def tool_schemas() -> list[ToolSchema]:
    """Static tool schemas + auto-published engine-step schemas.

    The static list (TOOL_SCHEMAS) is the canonical registry for LLM-facing
    tool definitions. Engine-steps registered via @register_step are appended
    dynamically so callers (e.g. AgentLoop.invoke) always see the full set.
    """
    base = list(TOOL_SCHEMAS)
    for entry in _engine_steps_mod._REGISTRY.values():
        base.append(ToolSchema(
            name=entry.name,
            description=entry.description,
            input_schema=entry.input_schema,
        ))
    return base
