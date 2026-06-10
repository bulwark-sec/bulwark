"""vault tool handlers."""
import json
import warnings
from collections.abc import Callable
from pathlib import PurePosixPath
from typing import Any

import hellhound.agent.tool_helpers as _th
from hellhound.agent.propagation import (
    evaluate_propagation,
    format_suggestion_for_agent,
)
from hellhound.agent.tool_helpers import (
    _KIND_TO_MODEL,
    _build_vault_summary,
    _capture_hints_for,
    _find_duplicate_finding,
    _format_past_attack_memory_block,
    _note_name_suggestions,
    _note_not_found_msg,
    _recall,
    _resolve_note_fuzzy,
    _truncate_execute_output,
)
from hellhound.audit import AuditLog
from hellhound.guards import ScopeGuard
from hellhound.lessons import find_similar as _find_similar_lessons
from hellhound.lessons import normalize_component
from hellhound.sandbox import Sandbox
from hellhound.vault import Finding, Vault
from hellhound.vault.body import body_lint
from hellhound.vault.memory import EngagementMemoryError

# Auto-recall fires once per DISTINCT tech-stack across a session's hosts.
# Capped so a huge host range can't trigger unbounded recall queries; the agent
# can always call recall_past_attacks manually beyond the cap.
_MAX_AUTO_RECALL_STACKS = 8


def _stack_key(tech_stack: list[Any]) -> str:
    """Canonical dedup key for a host's tech stack.

    Uses the recall matcher's own normalization (lowercase + patch-version
    strip) so stacks differing only by patch level — which would surface the
    same lessons — map to the same key and don't re-inject. Distinct stacks
    (e.g. a Linux web host vs. a Windows DC) get different keys and each
    trigger their own recall.
    """
    norm = {normalize_component(str(c)) for c in tech_stack if str(c).strip()}
    return "|".join(sorted(norm))


def _format_body_advisory(warnings: list[str]) -> str:
    """Render the soft body-structure nudge appended to a write/update result.

    Advisory only — the note was saved. Tells the agent which report sections
    are missing so it can strengthen the note with update_note later."""
    bullets = "\n".join(f"- {w}" for w in warnings)
    return (
        "note saved — body structure is incomplete (soft check, not blocking). "
        "Strengthen it with update_note when convenient:\n" + bullets
    )


def _handle_execute(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if sandbox is None or scope_guard is None:
        raise RuntimeError("'execute' requires sandbox and scope_guard")
    cmd = args["cmd"]
    scope_guard.check(cmd)  # raises ScopeViolation on out-of-scope/blacklisted
    timeout = int(args.get("timeout_seconds", 300))
    result = sandbox.execute(cmd, timeout=timeout)
    output = _truncate_execute_output(result.stdout)
    content = (
        f"exit_code={result.exit_code} truncated={result.truncated}\n"
        f"---STDOUT---\n{output}"
    )
    content += _capture_hints_for(content, sandbox)
    if audit is not None:
        audit.append({
            "event": "tool.result",
            "name": name,
            "exit_code": result.exit_code,
            "truncated": result.truncated,
        })
    return content, result.exit_code != 0

def _handle_read_note(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'read_note' requires vault")
    resolved = _resolve_note_fuzzy(vault, args["path"])
    if resolved is None:
        if audit is not None:
            audit.append({
                "event": "tool.error", "tool": name,
                "error": "note_not_found", "path": args["path"],
            })
        return _note_not_found_msg(vault, args["path"]), True
    content = vault._resolve(resolved).read_text()
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "bytes": len(content), "resolved": resolved,
        })
    return content, False

def _handle_write_note(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'write_note' requires vault")
    path = args["path"]
    kind = args["kind"]
    body = args["body"]
    fm = args.get("frontmatter") or {}
    propagation_block = ""
    if kind == "raw":
        target = vault._resolve(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(body)
    else:
        model = _KIND_TO_MODEL[kind]
        meta = model.model_validate(fm)
        # V0.5: reject incomplete frontmatter BEFORE writing.
        # The model can re-call write_note with the missing fields.
        errors = meta.completeness_errors()
        if errors:
            bullets = "\n".join(f"- {e}" for e in errors)
            msg = (
                f"frontmatter incomplete — note NOT saved at {path}. "
                f"Re-call write_note with these fixed:\n{bullets}"
            )
            if audit is not None:
                audit.append({
                    "event": "tool.error",
                    "tool": name,
                    "error": "frontmatter_incomplete",
                    "errors": errors,
                    "path": path,
                })
            return msg, True
        # Finding dedup: refuse a second F-ID for the same
        # (host, port, normalized title). Chains are exempt — they
        # legitimately repeat titles across hypothesis variants.
        if kind == "finding" and isinstance(meta, Finding):
            dup_rel = _find_duplicate_finding(vault, meta)
            if dup_rel is not None:
                msg = (
                    f"duplicate finding — `{meta.host}:{meta.port}` already has "
                    f"a finding titled `{meta.title}` at {dup_rel}. "
                    f"Call `update_note` on that path instead to add new evidence."
                )
                if audit is not None:
                    audit.append({
                        "event": "tool.error",
                        "tool": name,
                        "error": "duplicate_finding",
                        "existing": dup_rel,
                        "rejected_id": meta.id,
                    })
                return msg, True
        vault.write_note(path, meta, body)
        # R2: surface deterministic next-move suggestions on a
        # confirmed finding so the model reads them in this same
        # result instead of relying on a later vault read.
        if isinstance(meta, Finding) and meta.status == "confirmed":
            sugs = evaluate_propagation(meta)
            if sugs:
                propagation_block = "\n\n".join(
                    format_suggestion_for_agent(s) for s in sugs
                )
    # Soft body-structure lint (V-body): the note is already saved; this only
    # nudges the agent toward report-grade sections. raw/unknown kinds → [].
    body_warnings = body_lint(kind, body)
    if audit is not None:
        entry: dict[str, Any] = {"event": "tool.result", "name": name, "path": path}
        if body_warnings:
            entry["body_warnings"] = body_warnings
        audit.append(entry)
    result_str = f"wrote {path}"
    if body_warnings:
        result_str = result_str + "\n" + _format_body_advisory(body_warnings)
    if propagation_block:
        result_str = result_str + "\n" + propagation_block
    # v3.10 phase A: when a Host note is written, auto-expand
    # ScopeGuard's authorized domains to cover the discovered
    # hostname / filename slug. Validated against the host's IP
    # being in the static scope — fabricated host notes with
    # out-of-scope IPs cannot escape.
    if kind == "host" and scope_guard is not None:
        fm_ip = str(fm.get("ip", "")).strip()
        if fm_ip:
            fm_hostname = str(fm.get("hostname", "")).strip()
            candidates: set[str] = set()
            if fm_hostname and "." in fm_hostname:
                candidates.add(fm_hostname)
            # Filename slug: hosts/<slug>.md → <slug>
            slug = PurePosixPath(path).stem
            if "." in slug and " " not in slug:
                candidates.add(slug)
            for c in candidates:
                scope_guard.expand_to(c, fm_ip)
    # Auto-inject past-attack memory for each DISTINCT tech-stack discovered
    # across the session's hosts. Multi-host / AD boxes expose several stacks
    # (a Linux web host, then a Windows DC); recalling only once per session —
    # the old behaviour — starved every host after the first. We dedup by a
    # normalized stack key so the SAME stack never re-injects, but a NEW stack
    # does, capped to guard against runaway on large ranges.
    try:
        tech_stack_raw = fm.get("tech_stack") or []
        if (
            kind == "host"
            and isinstance(tech_stack_raw, list)
            and tech_stack_raw
            and sandbox is not None
        ):
            seen: set[str] = sandbox._lessons_auto_inject_stacks
            stack_key = _stack_key(tech_stack_raw)
            if stack_key not in seen and len(seen) < _MAX_AUTO_RECALL_STACKS:
                matches = _find_similar_lessons(
                    list(tech_stack_raw),
                    lessons_path=_th._lessons_path_for(),
                    limit=3,
                )
                payload_matches: list[dict[str, Any]] = [
                    {
                        "lesson_id": lesson.id,
                        "engagement": lesson.engagement,
                        "signature": {
                            "tech_stack": list(lesson.signature.tech_stack),
                            "ports": list(lesson.signature.ports),
                            "outcome": lesson.signature.outcome,
                        },
                        "chain": lesson.chain,
                        "key_steps": list(lesson.key_steps),
                        "jaccard": round(score, 2),
                    }
                    for lesson, score in matches
                ]
                if payload_matches:
                    block = _format_past_attack_memory_block(payload_matches)
                    result_str = result_str + "\n" + block
                    # Mark this stack recalled only on a real hit, so a no-match
                    # stack stays re-queryable if lessons land for it later.
                    seen.add(stack_key)
                    if audit is not None:
                        audit.append({
                            "event": "auto.recall_lessons",
                            "tech_stack": list(tech_stack_raw),
                            "matches": len(payload_matches),
                        })
    except Exception as exc:
        # Auto-inject is best-effort: it must never fail the write_note. But
        # don't degrade SILENTLY (AGENTS.md rule 6) — surface a warning so a
        # broken lessons store is visible instead of vanishing.
        warnings.warn(
            f"past-attack auto-inject skipped: {type(exc).__name__}: {exc}",
            stacklevel=2,
        )
    return result_str, False

def _handle_update_note(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'update_note' requires vault")
    kind = args["kind"]
    resolved = _resolve_note_fuzzy(vault, args["path"])
    if resolved is None:
        if audit is not None:
            audit.append({
                "event": "tool.error", "tool": name,
                "error": "note_not_found", "path": args["path"],
            })
        return _note_not_found_msg(vault, args["path"]), True
    path = resolved
    model = _KIND_TO_MODEL[kind]
    patch = args.get("frontmatter_patch") or None
    body = args.get("body")  # None means body unchanged
    vault.update_note(path, model, frontmatter_patch=patch, body=body)
    # Lint the body only when the agent actually supplied a new one.
    body_warnings = body_lint(kind, body) if body is not None else []
    if audit is not None:
        entry: dict[str, Any] = {"event": "tool.result", "name": name, "path": path}
        if body_warnings:
            entry["body_warnings"] = body_warnings
        audit.append(entry)
    result_str = f"updated {path}"
    if body_warnings:
        result_str = result_str + "\n" + _format_body_advisory(body_warnings)
    return result_str, False

def _handle_list_notes(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'list_notes' requires vault")
    paths = vault.list_notes(args.get("subdir", ""))
    content = "\n".join(paths) if paths else "(empty)"
    if audit is not None:
        audit.append({"event": "tool.result", "name": name, "count": len(paths)})
    return content, False

def _handle_search_vault(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'search_vault' requires vault")
    paths = vault.search(args["query"])
    content = "\n".join(paths) if paths else "(no hits)"
    if audit is not None:
        audit.append({"event": "tool.result", "name": name, "count": len(paths)})
    return content, False

def _handle_vault_summary(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'vault_summary' requires vault")
    summary = _build_vault_summary(vault)
    content = json.dumps(summary, indent=2, default=str)
    if audit is not None:
        audit.append({"event": "tool.result", "name": name,
                      "counts": summary["counts"]})
    return content, False

def _handle_register_vhost(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if scope_guard is None:
        raise RuntimeError("'register_vhost' requires scope_guard")
    hostname = str(args.get("hostname", ""))
    observed_ip = str(args.get("observed_ip", ""))
    if not hostname or not observed_ip:
        return "hostname and observed_ip are both required", True
    ok = scope_guard.expand_to(hostname, observed_ip)
    if audit is not None:
        audit.append({
            "event": "tool.result", "name": name,
            "hostname": hostname, "observed_ip": observed_ip, "registered": ok,
        })
    if not ok:
        return (
            f"vhost '{hostname}' NOT registered — observed_ip "
            f"'{observed_ip}' is not in the authorized IP scope. "
            "Only an in-scope IP can seed a vhost expansion.",
            True,
        )
    return (
        f"vhost '{hostname}' registered for observed_ip '{observed_ip}'. "
        "Subsequent commands using this hostname will pass the scope guard.",
        False,
    )

def _handle_recall(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'recall' requires vault")
    query = args["query"]
    kind = args.get("kind", "any")
    hits = _recall(vault, query, kind)
    if hits:
        content = "\n\n".join(
            f"## {path}\n{snippet}" for path, snippet in hits
        )
    else:
        suggestions = _note_name_suggestions(vault, query)
        content = f"(no hits for '{query}' in {kind})"
        if suggestions:
            content += " — did you mean: " + ", ".join(suggestions)
    if audit is not None:
        audit.append({"event": "tool.result", "name": name,
                      "count": len(hits), "kind": kind})
    return content, False


def _handle_memory_write(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'memory_write' requires vault")
    table = str(args.get("table", ""))
    data = args.get("data") or {}
    if not isinstance(data, dict):
        return "memory_write: 'data' must be an object of column→value", True
    try:
        rowid = vault.memory.write(table, data)
    except EngagementMemoryError as e:
        return f"memory_write rejected: {e}", True
    if audit is not None:
        audit.append({"event": "tool.result", "name": name,
                      "table": table, "id": rowid})
    return f"wrote {table} (id={rowid})", False


def _handle_memory_query(
    name: str, args: dict[str, Any], *,
    vault: Vault | None, sandbox: Sandbox | None,
    scope_guard: ScopeGuard | None, audit: AuditLog | None,
) -> tuple[str, bool]:
    if vault is None:
        raise RuntimeError("'memory_query' requires vault")
    try:
        rows = vault.memory.query(str(args.get("sql", "")))
    except EngagementMemoryError as e:
        return f"memory_query rejected: {e}", True
    out = json.dumps(rows, default=str)
    if len(out) > 16000:  # keep a runaway result set out of the context
        out = out[:16000] + f"\n... [{len(rows)} rows, truncated]"
    if audit is not None:
        audit.append({"event": "tool.result", "name": name, "rows": len(rows)})
    return out, False


HANDLERS: dict[str, Callable[..., tuple[str, bool]]] = {
    "execute": _handle_execute,
    "read_note": _handle_read_note,
    "write_note": _handle_write_note,
    "update_note": _handle_update_note,
    "list_notes": _handle_list_notes,
    "search_vault": _handle_search_vault,
    "vault_summary": _handle_vault_summary,
    "register_vhost": _handle_register_vhost,
    "recall": _handle_recall,
    "memory_write": _handle_memory_write,
    "memory_query": _handle_memory_query,
}
