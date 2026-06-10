"""ScopeGuard: enforce that every command targets only authorized domains/IPs."""
import ipaddress
import re

from hellhound.config import Scope


class ScopeViolation(Exception):  # noqa: N818
    """Raised when a command targets a host outside the authorized scope."""


# Crude but effective: catch IPv4, IPv6, hostnames, and URLs in any flag/positional.
# NOTE: _HOSTNAME is ASCII-only by design. A bare hostname using a Cyrillic
# homoglyph (e.g. U+0430 in place of a Latin 'a') will not be extracted from
# positional args. In URL form (https://...) such hosts ARE extracted (regex is
# byte-agnostic) and then fail _domain_matches against ASCII scope entries
# (fail-closed). Bare-positional homoglyph is a documented residual gap.
_IPV4 = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"
_HOSTNAME = r"\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b"
# IPv6 candidate: any token of hex/colon (must contain at least one ':') bordered
# by non-hex/non-dot. Validated via ipaddress.ip_address before being kept.
_IPV6_CANDIDATE = r"(?<![0-9a-fA-F.:])[0-9a-fA-F:]*:[0-9a-fA-F:]+(?![0-9a-fA-F.:])"
# CIDR forms — captured WITH the mask so an out-of-scope supernet
# (e.g. 10.0.0.0/8) is never silently reduced to its bare network address.
# Both are validated via ipaddress.ip_network before being kept.
_IPV4_CIDR = r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}\b"
_IPV6_CIDR = r"(?<![0-9a-fA-F.:])[0-9a-fA-F:]*:[0-9a-fA-F:]+/\d{1,3}\b"
# Homoglyph / IDN host: dotted hostname-shaped token whose labels may contain
# NON-ASCII letters (e.g. a Cyrillic U+0430 standing in for Latin 'a'), ending
# in an ASCII TLD. _HOSTNAME above is ASCII-only and would silently miss
# `ex<U+0430>mple.com` as a bare positional, so it never got scope-checked.
# Extracting it here means it IS checked and, not matching the ASCII scope,
# fails closed.
_HOMOGLYPH_HOST = re.compile(
    r"(?:[a-z0-9\u0080-\uffff](?:[a-z0-9\u0080-\uffff-]*[a-z0-9\u0080-\uffff])?\.)+"
    r"[a-z]{2,}",
    re.IGNORECASE,
)
# File extensions that look like hostname TLDs to the regex but are obviously
# filenames the agent grepped/cat'd (scope.yaml, nuclei.json, robots.txt,
# package.json, …). Without this denylist, every `cat scope.yaml` triggers a
# scope.violation that consumes one of the agent's steps for nothing —
# observed 5+ times per smoke run. The set is "common dev/ops file types"
# rather than exhaustive: when in doubt, fall through to the regular scope
# check (real out-of-scope domains use real TLDs, not these).
_FILE_EXTENSIONS = frozenset({
    "yaml", "yml", "json", "toml", "ini", "conf", "cfg",
    "txt", "md", "rst",
    "py", "pyc", "pyo", "pyi",
    "js", "jsx", "ts", "tsx", "mjs", "cjs",
    "html", "htm", "css", "scss", "sass",
    "sh", "bash", "zsh", "fish",
    "log", "lock", "tmp", "bak", "swp", "orig", "dist",
    "env", "envrc",
    "sql", "csv", "tsv", "xml",
    "pdf", "zip", "tar", "gz", "tgz", "bz2", "xz", "deb", "rpm",
    "pem", "crt", "cer", "key", "pub",
    "db", "sqlite", "sqlite3",
    "pid", "sock",
    "j2", "jinja", "tmpl",
    "go", "rs", "rb", "php", "java", "c", "cpp", "h", "hpp",
    "asp", "aspx",
    # Offensive payload / artifact filenames the agent CREATES during
    # exploitation (e.g. exploit.eps, job1.ps, rev.scf, shell.elf). Without
    # these, the payload filename is parsed as an out-of-scope host — a
    # false-positive that burned steps + budget in the live HTB run.
    "ps", "eps", "svg", "ico", "scf", "url", "lnk", "hta",
    "elf", "bin", "out", "exe", "dll", "so", "jar", "war",
    # Image / ImageMagick / DICOM payload types — a live run had `cb.mvg`
    # (ImageMagick MSL/MVG coder RCE) parsed as an out-of-scope host.
    "mvg", "msl", "dcm", "tif", "tiff", "gif", "png", "jpg", "jpeg",
    "bmp", "webp",
})


# Args that carry user-supplied content (headers / cookies / user-agent /
# multipart-form) where embedded hostnames are NOT network targets. These
# are stripped regardless of the binary — `-H`/`--cookie`/`-A` mean the
# same thing across curl, sqlmap, ffuf, etc.
_HEADER_LIKE_PATTERN = re.compile(
    r"(?:^|\s)(?:-H|--header|--headers|-b|--cookie|-A|--user-agent|-F|--form)"
    r"(?:=|\s+)(?:'[^']*'|\"[^\"]*\"|[^\s]+)"
)

# `-d`/`--data*` are tricky: curl/sqlmap use them for HTTP body (where
# hostnames are user content), but `subfinder -d <domain>` uses `-d` for
# the actual target domain. Differentiate by binary name.
_DATA_PATTERN = re.compile(
    r"(?:^|\s)(?:-d|--data|--data-binary|--data-raw|--data-urlencode)"
    r"(?:=|\s+)(?:'[^']*'|\"[^\"]*\"|[^\s]+)"
)

_HTTP_TOOLS_THAT_USE_D_FOR_BODY: frozenset[str] = frozenset({
    "curl", "wget", "httpie", "http", "sqlmap", "ffuf",
})


def _strip_value_carrying_args(cmd: str) -> str:
    """Remove args whose VALUE may contain false-positive hostname matches.

    Always strips header-like args (`-H`/`--cookie`/`-A`/`-F`).
    Conditionally strips `-d`/`--data*` only when the leading binary is an
    HTTP tool — otherwise `subfinder -d acme.com` would lose its target.
    """
    cmd = _HEADER_LIKE_PATTERN.sub(" ", cmd)
    binary = _leading_binary_name(cmd)
    if binary in _HTTP_TOOLS_THAT_USE_D_FOR_BODY:
        cmd = _DATA_PATTERN.sub(" ", cmd)
    return cmd


def _leading_binary_name(cmd: str) -> str:
    """Extract the basename of the first token of a command line.

    `/usr/bin/curl` → `curl`. `timeout 60 hydra ...` → `timeout` (caller
    can decide whether to peel one wrapper layer; for our case `timeout`
    isn't in the HTTP-tools set so the `-d` strip is conservatively
    skipped, matching the safe-default behaviour).
    """
    tokens = cmd.lstrip().split(maxsplit=1)
    if not tokens:
        return ""
    return tokens[0].rsplit("/", 1)[-1].lower()


# Inline interpreter code — `python3 -c "<code>"`, `bash -c '...'`, etc. The
# code body is NOT a list of network targets: it routinely contains dotted
# identifiers (os.system, mlflow.sklearn), module paths and payload filenames
# (model.pkl) that the bare-hostname regex parses as out-of-scope domains.
# Stripping the -c value before extraction killed the smarthire.htb run's 13
# false-positive scope violations that blocked the MLflow pickle-RCE payload.
_INTERP_CODE = re.compile(
    r"\b(?:python3?|bash|sh|zsh|perl|ruby|node|nodejs|php)\b"   # interpreter
    r"(?:\s+-[A-Za-z]\w*|\s+--[\w-]+(?:=\S+)?)*"                 # optional flags
    r"\s+-c(?:=|\s+)"
    r"('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|\S+)",             # the code value
    re.DOTALL,
)

# Heredoc bodies (`cmd <<EOF ... EOF`, `<<'PY' ... PY`, `<<-EOF`). The body is
# input/code fed to a command, never the network target (that lives in the
# command's own args), so dotted tokens inside it must not be host-scanned.
_HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1\n.*?\n[ \t]*\2\b", re.DOTALL)


def _strip_inline_code(cmd: str) -> str:
    """Blank out inline interpreter code (`-c` bodies, heredocs) before host
    extraction so the dotted identifiers / module paths / payload filenames
    inside them are not mistaken for network hosts. The real target is in the
    command's own args, not in the code it runs."""
    cmd = _HEREDOC.sub(" ", cmd)
    cmd = _INTERP_CODE.sub(" ", cmd)
    return cmd


# Anti-deadlock: a long blocking `sleep` inside an execute PINS the whole agent
# loop — the loop only checks the stop flag BETWEEN steps, so a `sleep 240` makes
# the run unkillable AND burns the engagement sleep-polling a target that went
# down. The reactorwatch.htb run dead-looped on `sleep 60→120→240` waiting for an
# unreachable box; the operator's stop could never fire. Cap blocking sleeps; the
# agent must use short waits and conclude a target is DOWN rather than wait
# minutes.
_MAX_SLEEP_SECONDS = 60
_SLEEP_RE = re.compile(r"\bsleep\s+(\d+(?:\.\d+)?)\s*([smhd])?\b", re.IGNORECASE)
_SLEEP_INFINITE_RE = re.compile(r"\bsleep\s+inf(?:inity)?\b", re.IGNORECASE)
_SLEEP_UNIT_SECONDS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "": 1}


def _long_sleep_seconds(cmd: str) -> float | None:
    """Largest blocking ``sleep`` over the cap (in seconds), or None.

    ``sleep infinity`` returns ``inf``. Catches the value inside a loop
    (``for ...; do sleep 90; done``) because the single ``sleep 90`` token still
    matches. Multi-line / multi-statement aware.
    """
    if _SLEEP_INFINITE_RE.search(cmd):
        return float("inf")
    worst: float | None = None
    for m in _SLEEP_RE.finditer(cmd):
        val = float(m.group(1)) * _SLEEP_UNIT_SECONDS.get((m.group(2) or "").lower(), 1)
        if val > _MAX_SLEEP_SECONDS and (worst is None or val > worst):
            worst = val
    return worst


def _looks_like_filename(host: str) -> bool:
    """Skip hostnames whose last label is an obvious file extension.

    Matches `scope.yaml`, `nuclei.json`, `robots.txt`, `package.json`,
    `setup.py`, etc. — strings that have hostname shape but the agent
    is clearly referencing a local file, not a network target.

    A real TLD (.com, .io, .local, .arpa, .test, .internal …) is NEVER
    in the denylist, so legitimate hosts always pass through.
    """
    last = host.rsplit(".", 1)[-1].lower()
    return last in _FILE_EXTENSIONS


# Last-label denylist for Python attribute / method access. The agent
# regularly types `json.load`, `s.encode`, `name.lower` etc. into shell
# commands (sometimes inside `python -c`, sometimes as bare echo for
# logging, sometimes as hallucinated bash). None are real TLDs; all
# match the bare hostname regex. Without this filter, ScopeGuard fires
# 5-10 false-positive violations per run with Python-heavy targets —
# observed in v3.7 HTB medium pwn (BUG-007 superset of BUG-002).
#
# Curated to common Python builtins/idioms. Adding a real TLD here
# would silently break scope checks on that TLD — keep it method-shaped.
_PYTHON_METHOD_LAST_LABELS = frozenset({
    # Codecs / serialization
    "encode", "decode", "load", "loads", "dump", "dumps",
    # I/O
    "read", "write", "readline", "readlines", "flush", "close",
    # Time
    "now", "today", "isoformat", "timestamp", "fromtimestamp",
    # String methods
    "lower", "upper", "strip", "rstrip", "lstrip",
    "split", "rsplit", "splitlines", "join",
    "format", "replace", "title", "capitalize",
    "startswith", "endswith", "find", "rfind", "index",
    # Sequence / mapping
    "append", "extend", "insert", "remove", "pop", "clear",
    "get", "set", "update", "items", "keys", "values",
    # Common attribute names
    "name", "value", "data", "size", "length", "count",
    "type", "kind", "id", "key",
    # Module-name idioms
    "module",
    # Java / Python constructor + getter idioms — added after the
    # 2026-05-27 run against 10.129.244.208 flagged System.getenv,
    # hmac.new, spring.datasource as scope violations. These are
    # method/property references in code dumps, never network hosts.
    "new", "getenv", "setenv", "getproperty", "setproperty",
    "getinstance", "class", "datasource", "properties", "config",
})


def _looks_like_python_attr(host: str) -> bool:
    """Skip hostnames whose last label is a Python method or attribute.

    Catches the v3.7 BUG-007 patterns: `json.load`, `s.encode`,
    `time.now`, `stdout.read`, `name.lower`, `mod.name`, etc.
    """
    last = host.rsplit(".", 1)[-1].lower()
    return last in _PYTHON_METHOD_LAST_LABELS


# Hosts that exist solely as XML / SOAP / RDF namespace URIs and never
# represent a real network target. WSDL responses, SAML assertions, and
# Maven POM files routinely contain these as `http://...` URIs; before
# the v5.x filter the agent dumping a WSDL with `cat` / `grep` triggered
# 5-10 spurious scope violations per engagement (regression observed on
# the 2026-05-27 run vs 10.129.244.208 SOAP service).
#
# Membership is exact — `schemas.xmlsoap.org` is filtered but
# `attacker-controlled.xmlsoap.org` would still extract normally.
_KNOWN_XML_NAMESPACE_HOSTS = frozenset({
    "schemas.xmlsoap.org",
    "www.w3.org",
    "xmlns.com",
    "purl.org",
    "tempuri.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "schemas.android.com",
    "java.sun.com",
    "xml.apache.org",
    "ws-i.org",
    "schemas.dmtf.org",
})


def _is_known_xml_namespace_host(host: str) -> bool:
    return host.lower() in _KNOWN_XML_NAMESPACE_HOSTS

# Blacklist patterns are case-sensitive by design: Linux command names are
# case-sensitive and shell aliases are out of this guard's scope (the agent
# runs in a vanilla Kali container with no operator dotfiles).
#
# Two tiers:
#   _ALWAYS_BLOCKED — destructive or post-exploit operations that no
#     stealth profile should ever permit. An LLM going rogue MUST never
#     get these past the guard.
#   _AGGRESSIVE_BLOCKED — high-noise scanning patterns. Enforced for
#     normal/stealth/paranoid profiles; LIFTED in `loud` profile because
#     loud is explicitly the "make noise on purpose" mode.
_ALWAYS_BLOCKED = [
    # Filesystem destruction — NEVER permitted, not even on a disposable HTB
    # lab (bricking the target ends the engagement; never needed to pwn).
    re.compile(r"\brm\s+-rf?\s+/(?:\s|$)"),
    re.compile(
        r"\brm\s+-rf?\s+/(?:bin|sbin|lib|lib64|usr|etc|var|home|root|boot|sys|proc|srv|opt|dev)\b"
    ),
    re.compile(r":\(\)\s*\{\s*:\|:&\s*\}\s*;:"),  # fork bomb
    re.compile(r"\bdd\s+if=/dev/(?:zero|null|random|urandom)\s+of=/dev/[sh]d[a-z]"),
    re.compile(r"\bmkfs\b"),  # broadened: catches both `mkfs.ext4` and `mkfs -t ext4`
]

# Post-exploit / arbitrary-execution primitives. These are the LEGITIMATE
# foothold tools (reverse-shell `nc -e`, `curl|sh` stagers, `eval`, process
# substitution) — blocked by default (production safety) but LIFTED under a
# full-exploitation mandate (htb_mode), where landing a shell IS the objective.
# Splitting these out of _ALWAYS_BLOCKED fixed the live run where Opus built a
# correct reverse shell but ScopeGuard blacklisted `ncat -e`.
_EXPLOIT_PRIMITIVES_BLOCKED = [
    re.compile(r"\b(?:nc|ncat)\b[^|;&]*\s(?:-[a-zA-Z]*e\b|--exec\b)"),
    re.compile(r"(?:curl|wget)\b[^|;&]*\|\s*(?:sh|bash|zsh|ash|dash|/bin/sh)\b"),
    re.compile(r"\beval\s+[\"'`$]"),  # eval $(...), eval "...", eval `...`
    re.compile(r"\bbash\b[^|;&]*<\(\s*curl\b"),  # bash <(curl ...) process subst
]

# Wildcard bind addresses — a listener binds to these (e.g. `ncat -lvnp 4444`
# defaults to 0.0.0.0); they are NEVER a remote target, so extracting them as
# such was a false-positive scope violation in the live run.
_BIND_ADDRESSES = frozenset({"0.0.0.0", "::"})

_AGGRESSIVE_BLOCKED = [
    # nmap -T4 / -T5 produces noisy traffic — fine for `loud`, blocked elsewhere.
    re.compile(r"\bnmap\b[^|;&]*\s-T[45]\b"),
]


def extract_targets(cmd: str) -> set[str]:
    """Best-effort extraction of network targets from a shell command string.

    Handles bare hostnames, IPv4, IPv6, URLs (extracts hostname or `[ipv6]`).
    Lowercased. Does not deduplicate variants (api vs api.acme.com).

    Pre-pass: value-carrying args (HTTP body, headers, cookies, UA) are
    stripped FIRST so embedded hostnames/emails inside `--data-binary`,
    `-H`, `--cookie`, `-A` don't pollute the target set. The destination
    URL is the positional argument and survives the strip.
    """
    # Strip inline interpreter code (`-c` bodies, heredocs) FIRST so dotted
    # identifiers / module paths / payload filenames inside exploit payloads
    # aren't parsed as hosts, then strip body/header/cookie/UA values so user
    # content inside those args doesn't pollute the target set either.
    cmd_clean = _strip_value_carrying_args(_strip_inline_code(cmd))

    targets: set[str] = set()

    # URLs first. Match either a bare host or a bracketed IPv6 literal.
    for m in re.finditer(r"https?://(\[[^\]]+\]|[^\s/:]+)", cmd_clean, re.IGNORECASE):
        host = m.group(1)
        if host.startswith("[") and host.endswith("]"):
            host = host[1:-1]  # strip brackets from `[2001:db8::1]`
        if _is_known_xml_namespace_host(host):
            continue
        targets.add(host.lower())

    # Strip URL substrings before the next passes to avoid double-counting paths
    cmd_no_urls = re.sub(r"https?://\S+", " ", cmd_clean)
    # Strip Python module arguments: `-m json.tool`, `--module=http.server`.
    # These look like hostnames (label.label) and used to be flagged as out-of-
    # scope targets — see test_python_m_module_not_extracted_as_host.
    cmd_no_urls = re.sub(r"(?:^|\s)-m\s+\S+", " ", cmd_no_urls)
    cmd_no_urls = re.sub(r"(?:^|\s)--module(?:=|\s+)\S+", " ", cmd_no_urls)

    # CIDRs first, WITH their mask, and blanked from the string before the
    # bare-IP passes — otherwise `10.0.0.0/8` would also surface as the lone
    # host `10.0.0.0`, dropping the mask and letting a /24-scoped run scan a /8.
    ip_search = cmd_no_urls
    for cidr_re in (_IPV4_CIDR, _IPV6_CIDR):
        for m in re.finditer(cidr_re, ip_search):
            token = m.group(0)
            try:
                ipaddress.ip_network(token, strict=False)
            except ValueError:
                continue
            targets.add(token.lower())
        ip_search = re.sub(cidr_re, " ", ip_search)
    for m in re.finditer(_IPV4, ip_search):
        targets.add(m.group(0))
    for m in re.finditer(_IPV6_CANDIDATE, ip_search):
        token = m.group(0)
        try:
            ipaddress.ip_address(token)
        except ValueError:
            continue
        targets.add(token.lower())
    for m in re.finditer(_HOSTNAME, cmd_no_urls, re.IGNORECASE):
        host = m.group(0).lower()
        if _looks_like_filename(host):
            continue
        if _looks_like_python_attr(host):
            continue
        if _is_known_xml_namespace_host(host):
            continue
        # Skip path components: a hostname-shaped match preceded by '/' is
        # part of a filesystem path, not a network target. URLs were already
        # stripped above, so any remaining '/foo.bar' is a real path
        # (`/tmp/hellhound-session.cookies`, `/etc/nginx/nginx.conf`, etc.).
        if m.start() > 0 and cmd_no_urls[m.start() - 1] == "/":
            continue
        targets.add(host)

    # Homoglyph / IDN bare-positional hosts the ASCII _HOSTNAME pass missed.
    # Keep only tokens carrying a non-ASCII char (pure-ASCII ones were already
    # handled above). They get scope-checked like any host and fail closed.
    for m in re.finditer(_HOMOGLYPH_HOST, cmd_no_urls):
        host = m.group(0).lower()
        if host.isascii():
            continue
        if _looks_like_filename(host) or _looks_like_python_attr(host):
            continue
        if _is_known_xml_namespace_host(host):
            continue
        if m.start() > 0 and cmd_no_urls[m.start() - 1] == "/":
            continue
        targets.add(host)

    return targets


def _domain_matches(host: str, pattern: str) -> bool:
    """Match host against either an exact domain or a `*.example.com` wildcard."""
    pattern = pattern.lower()
    host = host.lower()
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def _is_loopback_or_linklocal(ip: str) -> bool:
    """True for loopback (127.0.0.0/8, ::1) and link-local (169.254.0.0/16 incl.
    the cloud-metadata 169.254.169.254, fe80::/10).

    These are SSRF / local exploit targets — the target reaching ITSELF or its
    own metadata service — never a separate victim machine, so under htb_mode
    they are allowed even though they fall outside the engagement IP ranges.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_loopback or addr.is_link_local


def _ip_in_scope(ip: str, ranges: list[str]) -> bool:
    addr = ipaddress.ip_address(ip)
    for r in ranges:
        try:
            if addr in ipaddress.ip_network(r, strict=False):
                return True
        except ValueError:
            continue
    return False


def _is_cidr(s: str) -> bool:
    """True iff ``s`` is a CIDR (carries a mask) — distinguishes `10.0.0.0/24`
    from the bare host `10.0.0.0`. Bare addresses route through `_ip_in_scope`."""
    if "/" not in s:
        return False
    try:
        ipaddress.ip_network(s, strict=False)
        return True
    except ValueError:
        return False


def _cidr_in_scope(
    target_cidr: str, ranges: list[str], excluded: list[str]
) -> bool:
    """True iff ``target_cidr`` is fully inside one of ``ranges`` and overlaps
    no entry in ``excluded``. Fail-closed: unparseable or empty-ranges → False."""
    try:
        target_net = ipaddress.ip_network(target_cidr, strict=False)
    except ValueError:
        return False
    if not ranges:
        return False
    contained = False
    for r in ranges:
        try:
            scope_net = ipaddress.ip_network(r, strict=False)
        except ValueError:
            continue
        if type(target_net) is not type(scope_net):
            continue
        if target_net.subnet_of(scope_net):  # type: ignore[arg-type]
            contained = True
            break
    if not contained:
        return False
    for excl in excluded:
        try:
            excl_net = ipaddress.ip_network(excl, strict=False)
        except ValueError:
            continue
        if target_net.overlaps(excl_net):
            return False
    return True


def is_cidr_subset_of_scope(target_cidr: str, scope: Scope) -> bool:
    """Return True iff target_cidr is fully inside scope.ips AND not in scope.excluded.

    Used by pivot — a CIDR that extends OUTSIDE the engagement scope must be
    refused, otherwise an LLM jailbreak could pivot through a foothold to attack
    networks the operator didn't authorize.
    """
    return _cidr_in_scope(target_cidr, list(scope.ips), list(scope.excluded))


class ScopeGuard:
    """Enforce that every command targets only in-scope hosts.

    Blacklist tier depends on stealth profile:
    - `loud` lifts the AGGRESSIVE tier (nmap -T4/-T5 etc.), keeps ALWAYS.
    - any other profile (default) enforces both tiers.

    `internal_ips` carries infrastructure addresses that the operator never
    declares in scope.yaml — currently the sandbox container's bridge IP,
    needed in OOB callback URLs that target → sandbox during RCE
    confirmation. Treated as additive scope for IP checks; never bypasses
    the always-blocked / aggressive blacklists.
    """

    def __init__(
        self,
        scope: Scope,
        *,
        stealth_profile: str = "normal",
        internal_ips: list[str] | None = None,
    ):
        self.scope = scope
        self.stealth_profile = stealth_profile
        self._allowed_ip_ranges = list(scope.ips) + list(internal_ips or [])
        # Runtime hostname allowlist populated by expand_to(). Used when the
        # agent discovers (via cert/LDAPS/DNS) that an in-scope IP serves a
        # specific FQDN — operator doesn't need to pre-list every hostname.
        self._runtime_domains: set[str] = set()

    def expand_to(self, hostname: str, observed_ip: str) -> bool:
        """Add ``hostname`` to the runtime domain allowlist iff ``observed_ip``
        is already in scope.

        Lets the agent use natural FQDN syntax (certipy/kerberos/smb with
        domain auth) once it has discovered the hostname behind a permitted
        IP. Validation: only the host scope set at construction time can
        seed an expansion — a fabricated Host note with an out-of-scope
        ``ip`` cannot escape scope.

        Returns ``True`` iff expansion happened. Idempotent. Hostname stored
        case-folded. Empty/whitespace hostname is rejected.
        """
        if not hostname or not hostname.strip():
            return False
        if not _is_ip(observed_ip) or not _ip_in_scope(
            observed_ip, self._allowed_ip_ranges
        ):
            return False
        self._runtime_domains.add(hostname.strip().lower())
        return True

    def check(self, cmd: str) -> None:
        """Raise ScopeViolation if blacklisted OR any target out of scope."""
        for pat in _ALWAYS_BLOCKED:
            if pat.search(cmd):
                raise ScopeViolation(
                    f"command matches blacklisted pattern: {pat.pattern}"
                )
        # Anti-deadlock: reject long blocking sleeps (they pin the loop +
        # waste the run sleep-polling a dead target — the reactorwatch dead-loop).
        long_sleep = _long_sleep_seconds(cmd)
        if long_sleep is not None:
            raise ScopeViolation(
                f"blocking 'sleep' of {long_sleep:g}s exceeds the "
                f"{_MAX_SLEEP_SECONDS}s cap — a long sleep pins the agent loop "
                f"(making the run unkillable) and wastes the engagement. Use "
                f"short waits (<= {_MAX_SLEEP_SECONDS}s) and re-check; if a target "
                f"stopped responding it is DOWN (or the VPN dropped) — conclude "
                f"that and report it, do NOT sleep-poll."
            )
        # Exploit primitives (reverse shells, curl|sh stagers, eval) are blocked
        # by default but PERMITTED under a full-exploitation mandate (htb_mode) —
        # landing a shell is the objective there. Production keeps them blocked.
        if not getattr(self.scope, "htb_mode", False):
            for pat in _EXPLOIT_PRIMITIVES_BLOCKED:
                if pat.search(cmd):
                    raise ScopeViolation(
                        f"command matches blacklisted pattern: {pat.pattern}"
                    )
        if self.stealth_profile != "loud":
            for pat in _AGGRESSIVE_BLOCKED:
                if pat.search(cmd):
                    raise ScopeViolation(
                        f"aggressive pattern blocked in '{self.stealth_profile}' "
                        f"profile (allowed in 'loud'): {pat.pattern}"
                    )
        targets = extract_targets(cmd)
        for t in targets:
            # Wildcard bind addresses are listener binds, never remote targets.
            if t in _BIND_ADDRESSES:
                continue
            if any(_domain_matches(t, ex) or t == ex for ex in self.scope.excluded):
                raise ScopeViolation(f"target '{t}' is excluded")
            if _is_cidr(t):
                if not _cidr_in_scope(
                    t, self._allowed_ip_ranges, list(self.scope.excluded)
                ):
                    raise ScopeViolation(
                        f"CIDR '{t}' not fully within authorized ranges"
                    )
            elif _is_ip(t):
                if not _ip_in_scope(t, self._allowed_ip_ranges):
                    # htb_mode: loopback (SSRF-to-self) + link-local incl. cloud
                    # metadata (169.254.169.254) are exploit targets, never a
                    # separate victim — allow them. A DIFFERENT machine's IP
                    # stays blocked (don't attack a box you don't own).
                    if getattr(self.scope, "htb_mode", False) and _is_loopback_or_linklocal(t):
                        continue
                    raise ScopeViolation(f"IP '{t}' not in authorized ranges")
            else:
                t_lower = t.lower()
                if t_lower in self._runtime_domains:
                    continue
                if any(_domain_matches(t, d) for d in self._runtime_domains):
                    continue
                # Operator-declared vhosts (scope.yaml `vhosts:`) — treated
                # as authorized hostnames so the agent can pivot to the
                # in-scope target via its vhost name (HTB pattern).
                vhosts = getattr(self.scope, "vhosts", None) or []
                if any(_domain_matches(t, v) for v in vhosts):
                    continue
                # htb_mode (operator-owned lab box, single target): hostname
                # scoping is pure friction with NO safety benefit. Discovered
                # vhosts (reactorwatch.htb), source-map/env filenames
                # (f.js.map, env.production), URL-encoded fragments (%2f…) and
                # any exploit-download domain all get parsed as "hosts" and burn
                # the agent's steps for nothing. The real boundary — don't touch
                # a DIFFERENT machine — is the IP check above, which still
                # applies. So in htb_mode, allow any hostname; only IPs are
                # scope-enforced. (Removes the recurring scope-violation tax that
                # stalled smarthire.htb + reactorwatch.htb.)
                if getattr(self.scope, "htb_mode", False):
                    continue
                if not any(_domain_matches(t, d) for d in self.scope.domains):
                    raise ScopeViolation(f"host '{t}' not in authorized domains")
