"""Pydantic schemas for vault notes (frontmatter + body)."""
from datetime import datetime
from typing import Annotated, Any, Literal

import yaml
from pydantic import BaseModel, Field, field_validator

FindingStatus = Literal["candidate", "confirmed", "not_exploitable", "false_positive"]


class Frontmatter(BaseModel):
    """Base for any vault note frontmatter."""

    def completeness_errors(self) -> list[str]:
        """Return human-readable errors for fields that are present in the
        schema but left at a non-actionable default. Empty list = the note
        is complete enough to be useful in a report.

        Subclasses override this; the base returns no errors.

        Consumed by agent/tools.py:dispatch_tool('write_note') — a non-empty
        list causes the note to be rejected with field-level guidance.
        """
        return []


# --- Evidence — multi-signal corroboration for a finding ----------------


class HttpRequestEvidence(BaseModel):
    """One HTTP request that supports the finding (a PoC or a corroborating
    observation). Status + excerpt let reports show the smoking gun without
    forcing the reader to re-run the request."""

    kind: Literal["http_request"] = "http_request"
    method: str = "GET"
    url: str
    status: int | None = None
    excerpt: str = ""


class CommandEvidence(BaseModel):
    """One shell command + a snippet of its output. For tools whose output
    isn't an HTTP response (nmap, subfinder, sqlmap, etc.)."""

    kind: Literal["command"] = "command"
    cmd: str
    output_excerpt: str = ""


class ObservationEvidence(BaseModel):
    """Free-text observation. Use for context an HTTP request or command
    can't capture (e.g. "the same path returns 404 for unauthenticated
    users but 200 with valid session cookie")."""

    kind: Literal["observation"] = "observation"
    text: str


class BrowserSessionEvidence(BaseModel):
    """One headless-browser interaction that supports the finding (v5.8+).

    Carries the rendered page URL, the cookies / sessionStorage observed,
    a tail of the console log, and a tail of the network request log.
    Use this for findings that only surface in a real DOM context — DOM
    XSS, post-login SPA bugs, JS-bundled secret leaks, etc. Long lists
    are truncated by the producer to keep the audit log readable.
    """

    kind: Literal["browser_session"] = "browser_session"
    url: str
    cookies: dict[str, str] = Field(default_factory=dict)
    console_log: list[str] = Field(default_factory=list)
    network_log: list[str] = Field(default_factory=list)


Evidence = Annotated[
    HttpRequestEvidence | CommandEvidence | ObservationEvidence | BrowserSessionEvidence,
    Field(discriminator="kind"),
]


class ExploitStep(BaseModel):
    """One step in a multi-step exploitation chain. Used in Finding.exploitation_chain.

    The optional `evidence_ref` cross-links the step to a specific Evidence
    entry in the parent Finding's `evidence` list. Two shapes accepted:

    - `int` — 0-based index into evidence (the natural reading; LLMs default
      to this). Reports render it as `#evidence-{n}` anchor.
    - `str` — explicit identifier ("evidence[0]", a path, etc.). Used when
      the step needs to reference evidence outside the parent Finding.

    BUG-008: prior to v3.7.1 only `str` was accepted, which trapped the
    LLM's natural intuition and dropped chains on validation error.
    """

    step: int
    description: str
    tool: str
    evidence_ref: int | str | None = None


class Finding(Frontmatter):
    id: str = Field(..., pattern=r"^F-\d{3,}$")
    title: str
    host: str
    port: int
    cvss: float = Field(..., ge=0.0, le=10.0)
    status: FindingStatus
    evidence: list[Evidence] = Field(default_factory=list)
    # CWE classification — e.g. "CWE-89" for SQLi. Lets the report engine
    # look up a remediation template from the CWE library and surface the
    # category alongside CVSS in the rendered table. Unset = generic
    # remediation fallback.
    cwe: str | None = Field(default=None, pattern=r"^CWE-\d+$")
    # CVSS vector string, e.g. "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".
    # Optional — most operators report just the score, but the vector
    # lets a reader recompute / understand the assumptions. No syntax
    # validation here (CVSS spec is large); accept any non-empty string.
    cvss_vector: str | None = None
    # Ordered list of exploitation steps (v3.6+). Each step names the tool
    # used and may include an evidence_ref that cross-links into the
    # evidence list above. Omitted for findings that don't yet have a
    # documented chain — pre-v3.6 vaults load exactly as before.
    exploitation_chain: list[ExploitStep] | None = None

    @field_validator("evidence", mode="before")
    @classmethod
    def _wrap_legacy_string(cls, v: Any) -> Any:
        """Backward-compat: pre-T161 findings stored evidence as a single
        string. Wrap it as a one-item list of ObservationEvidence so old
        vaults still load and old write_note calls (LLM might not have
        adopted the new schema yet) don't fail validation."""
        if isinstance(v, str):
            stripped = v.strip()
            if not stripped:
                return []
            return [{"kind": "observation", "text": stripped}]
        return v

    def completeness_errors(self) -> list[str]:
        errs: list[str] = []
        if not self.evidence:
            errs.append(
                "evidence is empty — add at least one entry. Each entry is "
                "{kind: http_request|command|observation, ...}. Example: "
                "[{kind: http_request, method: GET, url: /admin, status: 200, "
                "excerpt: '<html>admin panel</html>'}]"
            )
            return errs
        # status='confirmed' makes a stronger claim than 'candidate' —
        # require at least one piece of REPRODUCIBLE evidence, not just an
        # LLM observation. A confirmed finding must have either:
        #   - an http_request with a `status` code (proof the request ran), or
        #   - a command with a non-empty `output_excerpt` (proof it executed).
        # Observations alone never count as confirmation. This stops the
        # agent rubber-stamping speculative findings as if verified.
        if self.status == "confirmed":
            # Strong evidence must show the exploit actually SUCCEEDED, not just
            # that a request ran. So the HTTP status must be a real success /
            # redirect (2xx/3xx) or a server error (5xx — error-based SQLi, etc.).
            # A 4xx is a client-side rejection (401/403 = denied, 404 = absent):
            # it proves the request was refused, NOT that access/bypass worked —
            # the classic over-claim (a 403 sold as an "auth bypass"). A
            # fabricated 0 / out-of-range code is rejected too.
            has_strong = any(
                (
                    isinstance(e, HttpRequestEvidence)
                    and e.status is not None
                    and (200 <= e.status <= 399 or 500 <= e.status <= 599)
                )
                or (isinstance(e, CommandEvidence) and bool(e.output_excerpt.strip()))
                for e in self.evidence
            )
            if not has_strong:
                errs.append(
                    "status='confirmed' requires reproducible proof the exploit "
                    "SUCCEEDED — an http_request with a 2xx/3xx (access) or 5xx "
                    "(server error) status, or a command with a non-empty "
                    "`output_excerpt`. A 4xx (401/403 denied, 404 absent) shows "
                    "the request was REJECTED, not that it worked — that is not a "
                    "confirmation. Observations alone are not proof either. "
                    "Downgrade to status='candidate', or attach the successful "
                    "request/command result."
                )
        return errs


class Host(Frontmatter):
    hostname: str
    ip: str | None = None
    # alive is tri-state: None = the agent never confirmed reachability; True =
    # confirmed up; False = confirmed down. The template renders None as
    # "unknown" rather than misleadingly saying "no" when the field was just
    # omitted by the model. Regression: smoke run #4 reported `Alive: no` for
    # a host that was actually responding to HTTP.
    alive: bool | None = None
    tech_stack: list[str] = Field(default_factory=list)

    def completeness_errors(self) -> list[str]:
        errs: list[str] = []
        if self.alive is None:
            errs.append(
                "alive must be true or false — you observed this host, "
                "was it reachable?"
            )
        return errs


class Service(Frontmatter):
    host: str
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    service: str
    banner: str | None = None


CredentialSource = Literal[
    "default-creds",
    "leaked",
    "found-in-config",
    "weak-password",
    "session-hijack",
    "ntlm-relay",
    # v5.7 — AD depth sprint. The two AD attack-on-Kerberos-protocol classes
    # produce hashcat-compatible hash strings, not plaintext passwords; they
    # sit in Credential.hash with the appropriate `source` tag so the report
    # engine can distinguish "already cracked" from "still encrypted".
    "kerberoasted",
    "asreproasted",
    "other",
]


class Credential(Frontmatter):
    """Credential discovered during an engagement.

    Either `password` or `hash` should be present (not enforced; sometimes
    only a username is recoverable). `host:port` ties the credential to a
    discovered service. `source` documents how the credential was obtained
    so reports can rank confidence and remediation guidance.
    """

    host: str
    service: str
    port: int | None = None
    username: str
    password: str | None = None
    hash: str | None = None
    source: CredentialSource = "other"
    verified: bool = False

    def completeness_errors(self) -> list[str]:
        errs: list[str] = []
        password_set = self.password is not None and self.password.strip() != ""
        hash_set = self.hash is not None and self.hash.strip() != ""
        if not password_set and not hash_set:
            errs.append(
                "either password or hash must be set (non-empty) — "
                "a username alone is not a credential"
            )
        return errs


TriedStatus = Literal["failed", "no-signal", "partial"]


class TriedNote(Frontmatter):
    """Record of a tool attempt that produced no actionable signal.

    Written by the dispatcher (loop.py) when a tool result matches a known
    failure pattern. Surfaced by Layer 2 vault context injection so the
    agent doesn't re-try a dead-end. See
    docs/superpowers/specs/2026-05-11-v3.10-vault-pulse-design.md.
    """

    target: str
    intent: str
    status: TriedStatus
    last_attempt: datetime
    attempts: int = Field(..., ge=1)


def serialize_note(meta: Frontmatter, body: str) -> str:
    """Render `---\\n<yaml>\\n---\\n<body>`."""
    fm = yaml.safe_dump(meta.model_dump(mode="json"), sort_keys=False).strip()
    return f"---\n{fm}\n---\n{body}\n"


def parse_note[T: Frontmatter](text: str, model: type[T]) -> tuple[T, str]:
    """Return (frontmatter, body). Raise ValueError if no frontmatter."""
    if not text.startswith("---\n"):
        raise ValueError("Note has no YAML frontmatter")
    _, fm, body = text.split("---\n", 2)
    meta = model.model_validate(yaml.safe_load(fm))
    return meta, body
