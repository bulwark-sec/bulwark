"""Vault store: file-backed markdown notes with frontmatter."""
import os
import re
import threading
from pathlib import Path
from typing import TYPE_CHECKING

from hellhound.vault.body import body_lint
from hellhound.vault.schema import Finding, Frontmatter, parse_note, serialize_note

if TYPE_CHECKING:
    from hellhound.vault.memory import EngagementMemory


class Vault:
    """Markdown-backed long-term memory for an engagement."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        if not self.root.exists():
            raise FileNotFoundError(f"Vault root does not exist: {self.root}")
        # Guards next_finding_id against the chain-reasoner-vs-main-loop
        # race in a single-process engagement. Cross-process isolation is
        # already provided by per-engagement vault dirs.
        self._finding_id_lock = threading.Lock()
        # Per-instance read cache: {abs_path: (mtime, content)}. Keeps
        # vault_summary / recall from re-parsing the same notes on every
        # tool call. Invalidates whenever the file's mtime changes; write_note
        # additionally seeds the cache with the bytes it just wrote, because
        # mtime can repeat across rapid writes on some filesystems (WSL2 ext4)
        # and an mtime-only check would serve stale content after a write.
        self._content_cache: dict[Path, tuple[float, str]] = {}
        self._content_cache_lock = threading.Lock()
        # Lazily-opened SQLite structured-memory layer (credential matrix etc.),
        # stored next to the vault in the engagement dir. None until first use so
        # markdown-only callers never pay for it.
        self._memory: EngagementMemory | None = None
        self._memory_lock = threading.Lock()

    @property
    def memory(self) -> "EngagementMemory":
        """The engagement's structured-memory (SQLite) layer — created on first
        access at ``<engagement>/engagement.db`` (the vault's parent dir)."""
        with self._memory_lock:
            if self._memory is None:
                from hellhound.vault.memory import EngagementMemory
                self._memory = EngagementMemory(self.root.parent / "engagement.db")
            return self._memory

    def _resolve(self, rel: str) -> Path:
        target = (self.root / rel).resolve()
        if not target.is_relative_to(self.root):
            raise ValueError(f"Path '{rel}' is outside vault")
        return target

    def next_finding_id(self) -> str:
        """Atomically reserve and return the next free Finding ID 'F-NNN'.

        The caller's subsequent ``write_note`` will overwrite the placeholder
        with the real content. Two concurrent callers cannot get the same
        ID: a thread lock serialises the scan-and-claim, and the placeholder
        is created with ``O_EXCL`` so even outside the lock (e.g. another
        process) a collision would simply bump to N+1.

        Placeholder files match the ``F-NNN`` regex used by callers that
        scan for the next id, so an abandoned placeholder (caller crashed
        between claim and write) leaves the counter incrementing forward
        rather than silently re-using the id.
        """
        findings_dir = self.root / "findings"
        findings_dir.mkdir(parents=True, exist_ok=True)
        with self._finding_id_lock:
            existing: list[int] = []
            for rel in self.list_notes("findings"):
                m = re.search(r"F-(\d+)", rel)
                if m:
                    existing.append(int(m.group(1)))
            n = max(existing, default=0)
            while True:
                n += 1
                candidate = findings_dir / f"F-{n:03d}-pending.md"
                try:
                    fd = os.open(
                        str(candidate),
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o644,
                    )
                    os.close(fd)
                    return f"F-{n:03d}"
                except FileExistsError:
                    continue

    def write_note(self, rel: str = "", model: Frontmatter | None = None, body: str = "", *, path: str = "", meta: Frontmatter | None = None) -> Path:
        """Write note. Creates parent dirs if missing.

        Accepts either positional ``(rel, model, body)`` or keyword-only
        ``path=``, ``model=``/``meta=``, ``body=`` so that both the legacy
        LLM-dispatch call ``vault.write_note(path, meta, body)`` and the
        engine-step style ``vault.write_note(path=..., model=..., body=...)``
        work without duplication.
        """
        # Resolve overloaded arguments.
        effective_rel = path or rel
        effective_meta: Frontmatter | None = model or meta
        if not effective_rel:
            raise ValueError("write_note: 'rel'/'path' is required")
        if effective_meta is None:
            raise ValueError("write_note: 'model'/'meta' is required")
        target = self._resolve(effective_rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        serialized = serialize_note(effective_meta, body)
        target.write_text(serialized)
        # Refresh the read cache with what we just wrote. mtime alone is an
        # unreliable invalidation signal: some filesystems (e.g. WSL2 ext4)
        # reuse the same st_mtime for rapid consecutive writes, so a
        # read-after-write would otherwise serve stale content. We own this
        # write, so seed the cache with the fresh bytes keyed by the
        # post-write mtime.
        with self._content_cache_lock:
            self._content_cache[target] = (target.stat().st_mtime, serialized)
        # Clear any pending-id placeholder created by next_finding_id() —
        # the real finding file has now landed, the placeholder is no
        # longer needed as a "this id is taken" sentinel.
        if isinstance(effective_meta, Finding) and effective_meta.id:
            placeholder = self.root / "findings" / f"{effective_meta.id}-pending.md"
            if placeholder.exists() and placeholder.resolve() != target.resolve():
                placeholder.unlink()
        return target

    def cached_read_text(self, rel: str) -> str:
        """Read note text with mtime-validated cache.

        Returns the cached value if the file's mtime hasn't moved since
        the last read. write_note bumps mtime so writes always invalidate.
        Raises FileNotFoundError if the file doesn't exist.
        """
        target = self._resolve(rel)
        try:
            mtime = target.stat().st_mtime
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"No vault note at {rel}") from exc
        with self._content_cache_lock:
            cached = self._content_cache.get(target)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            content = target.read_text(errors="replace")
            self._content_cache[target] = (mtime, content)
            return content

    def read_note[T: Frontmatter](self, rel: str, model: type[T]) -> tuple[T, str]:
        """Read note and parse frontmatter. Raise FileNotFoundError if missing."""
        text = self.cached_read_text(rel)
        return parse_note(text, model)

    def update_note[T: Frontmatter](
        self,
        rel: str,
        model: type[T],
        frontmatter_patch: dict[str, object] | None = None,
        body: str | None = None,
    ) -> Path:
        """Read existing note, merge frontmatter patch, optionally replace body, write back.

        Patch fields override existing frontmatter; unspecified fields are preserved.
        Body is replaced entirely if provided; preserved otherwise. Raises
        FileNotFoundError if the note does not exist (use write_note to create).
        """
        existing_meta, existing_body = self.read_note(rel, model)
        if frontmatter_patch:
            merged = existing_meta.model_dump(mode="json") | dict(frontmatter_patch)
            new_meta = model.model_validate(merged)
        else:
            new_meta = existing_meta
        new_body = body if body is not None else existing_body
        # Delegate the write so the read cache is seeded with the fresh bytes
        # (see write_note): an mtime-only check can serve stale content after
        # a read-modify-write when the filesystem reuses mtimes (WSL2 ext4).
        return self.write_note(rel, new_meta, new_body)

    def list_notes(self, subdir: str = "") -> list[str]:
        """Return relative paths of all .md notes under subdir."""
        base = self._resolve(subdir) if subdir else self.root
        if not base.exists():
            return []
        return [
            str(p.relative_to(self.root)).replace("\\", "/")
            for p in base.rglob("*.md")
            if p.is_file()
        ]

    def search(self, query: str) -> list[str]:
        """Return relative paths of notes whose body or frontmatter contains query (case-insensitive substring).

        Uses simple Python scan to avoid a hard dependency on `rg` for unit tests.
        Production paths can swap in subprocess ripgrep for speed.
        """
        q = query.lower()
        hits: list[str] = []
        for rel in self.list_notes():
            target = self._resolve(rel)
            try:
                if q in target.read_text(errors="replace").lower():
                    hits.append(rel)
            except OSError:
                continue
        return sorted(hits)

    def rebuild_index(self) -> None:
        """Walk the vault and write a fresh INDEX.md with summary tables."""
        # (finding, body-lint warnings) so the index can flag notes whose
        # markdown body is missing report sections (soft check).
        findings: list[tuple[Finding, list[str]]] = []
        for rel in self.list_notes("findings"):
            try:
                meta, body = parse_note(self._resolve(rel).read_text(), Finding)
            except (ValueError, OSError):
                continue
            findings.append((meta, body_lint("finding", body)))
        findings.sort(key=lambda fb: -fb[0].cvss)

        host_count = len(self.list_notes("hosts"))
        service_count = len(self.list_notes("services"))
        thin = sum(1 for _, w in findings if w)

        lines = [
            "# Engagement INDEX",
            "",
            f"- {host_count} host{'s' if host_count != 1 else ''}",
            f"- {service_count} service{'s' if service_count != 1 else ''}",
            f"- {len(findings)} finding{'s' if len(findings) != 1 else ''}",
        ]
        if thin:
            lines.append(f"- {thin} finding{'s' if thin != 1 else ''} with an incomplete body")
        lines += [
            "",
            "## Findings (by CVSS desc)",
            "",
            "| ID | CVSS | Status | Body | Host:Port | Title |",
            "|---|---|---|---|---|---|",
        ]
        for f, warnings in findings:
            body_mark = "incomplete" if warnings else "ok"
            lines.append(
                f"| {f.id} | {f.cvss:.1f} | {f.status} | {body_mark} | "
                f"{f.host}:{f.port} | {f.title} |"
            )
        (self.root / "INDEX.md").write_text("\n".join(lines) + "\n")
