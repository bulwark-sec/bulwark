/**
 * InspectorPanel — right-side dockable detail view.
 *
 * Whatever the operator clicks (an event in /run, a vault file in
 * /vault) sets store.focusedItem; this panel renders the matching
 * detail. The dock is toggleable (Cmd+I or the topbar button) and
 * resizable via a 4px vertical grabber on its left edge.
 *
 * The dock is rendered alongside the main column (not inside it) so
 * it spans the full window height — distinct from the tab strip
 * which only spans the workspace column.
 */

import { useCallback, useEffect, useRef } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Copy, FileText, MousePointerClick, X } from 'lucide-react'

import { apiGet } from '@/lib/api'
import { cn } from '@/lib/cn'
import { useUiStore, type EventRecord } from '@/lib/store'
import { Pill } from '@/components/ui/Pill'
import { toast } from '@/components/ui/Toast'

type VaultFileBody = {
  rel: string
  frontmatter: Record<string, unknown>
  body: string
  raw: string
}

export function InspectorPanel() {
  const open = useUiStore((s) => s.inspectorOpen)
  const width = useUiStore((s) => s.inspectorWidth)
  const closeInspector = useUiStore((s) => s.closeInspector)
  const focused = useUiStore((s) => s.focusedItem)

  if (!open) return null

  return (
    <>
      <ResizeHandle />
      <aside
        style={{ width }}
        // Glass dock — translucent over the body gradient, hairline left border.
        className="relative flex h-full shrink-0 flex-col overflow-hidden border-l border-[var(--glass-border)] bg-[var(--color-panel)] backdrop-blur-xl backdrop-saturate-180"
        aria-label="Inspector"
      >
        {/* Top lip highlight */}
        <span
          aria-hidden
          className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent"
        />
        <header className="flex h-12 shrink-0 items-center justify-between border-b border-[var(--color-border)] px-3">
          <div className="flex items-center gap-2">
            <span className="text-[11px] font-semibold uppercase tracking-[0.10em] text-[var(--color-muted)]">
              Inspector
            </span>
            {focused && <KindPill kind={focused.kind} />}
          </div>
          <button
            type="button"
            onClick={closeInspector}
            aria-label="Close inspector"
            title="Close inspector · ⌘I"
            className="flex h-6 w-6 items-center justify-center rounded text-[var(--color-muted)] hover:bg-[var(--color-panel-2)] hover:text-[var(--color-fg)]"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </header>
        <div className="min-h-0 flex-1 overflow-auto">
          <InspectorBody />
        </div>
      </aside>
    </>
  )
}

function KindPill({ kind }: { kind: 'event' | 'vault-file' }) {
  if (kind === 'event') return <Pill tone="info">event</Pill>
  return <Pill tone="neutral">vault file</Pill>
}

function InspectorBody() {
  const focused = useUiStore((s) => s.focusedItem)
  if (!focused) return <EmptyInspector />
  if (focused.kind === 'event') return <EventInspector event={focused.data} />
  if (focused.kind === 'vault-file') return <VaultFileInspector {...focused.data} />
  return null
}

function EmptyInspector() {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center text-[var(--color-muted)]">
      <MousePointerClick className="h-6 w-6" />
      <div className="text-[13px] font-medium text-[var(--color-fg)]">Nothing inspected</div>
      <div className="max-w-[240px] text-[11px] leading-relaxed">
        Click an event on the Run page or a file in the Vault tree to inspect it here.
      </div>
    </div>
  )
}

// ---------- Event inspector ----------

function EventInspector({ event }: { event: EventRecord }) {
  const { type, _id, ...rest } = event
  const restKeys = Object.keys(rest)
  const json = JSON.stringify(event, null, 2)
  const copy = async () => {
    try { await navigator.clipboard.writeText(json); toast.success('Event JSON copied') }
    catch { toast.error('Copy failed') }
  }
  return (
    <div className="space-y-4 p-4">
      <div>
        <div className="mb-1 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
          type
        </div>
        <div className="font-mono text-[13px] text-[var(--color-fg)]">{String(type)}</div>
        <div className="mt-1 font-mono text-[10px] text-[var(--color-muted)]">id #{_id}</div>
      </div>

      {restKeys.length > 0 && (
        <div>
          <div className="mb-1 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
            payload
          </div>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1.5 font-mono text-[11px]">
            {restKeys.map((k) => (
              <div key={k} className="contents">
                <dt className="font-semibold text-[var(--color-muted)]">{k}</dt>
                <dd className="min-w-0 break-all text-[var(--color-fg)]">
                  {formatScalar(rest[k])}
                </dd>
              </div>
            ))}
          </dl>
        </div>
      )}

      <div>
        <div className="mb-1 flex items-center justify-between">
          <span className="text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
            raw json
          </span>
          <button
            type="button"
            onClick={copy}
            className="flex items-center gap-1 text-[10px] text-[var(--color-muted)] hover:text-[var(--color-accent)]"
          >
            <Copy className="h-3 w-3" />
            copy
          </button>
        </div>
        <pre className="overflow-auto rounded border border-[var(--color-border)] bg-[var(--color-bg)] p-2 font-mono text-[10px] leading-relaxed text-[var(--color-fg)]">
          {json}
        </pre>
      </div>
    </div>
  )
}

function formatScalar(v: unknown): string {
  if (v === null || v === undefined) return ''
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  try { return JSON.stringify(v) } catch { return String(v) }
}

// ---------- Vault file inspector ----------

function VaultFileInspector({ engagement, rel }: { engagement: string; rel: string }) {
  const q = useQuery({
    // Same queryKey as the Vault page so React Query shares the cache —
    // opening the inspector for the file you're already viewing is free.
    queryKey: ['file', engagement, rel],
    queryFn: () =>
      apiGet<VaultFileBody>(
        `/api/vault/engagements/${engagement}/file?rel=${encodeURIComponent(rel)}`,
      ),
  })

  return (
    <div className="space-y-4 p-4">
      <div className="flex items-center gap-2">
        <FileText className="h-3.5 w-3.5 text-[var(--color-muted)]" />
        <div className="min-w-0 font-mono text-[11px] text-[var(--color-fg)] break-all">{rel}</div>
      </div>
      <div className="font-mono text-[10px] text-[var(--color-muted)]">{engagement}</div>

      {q.isLoading && <div className="text-xs text-[var(--color-muted)]">loading…</div>}
      {q.isError && <div className="text-xs text-[var(--color-danger)]">failed to load</div>}
      {q.data && (
        <>
          {Object.keys(q.data.frontmatter).length > 0 && (
            <div>
              <div className="mb-1 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
                frontmatter
              </div>
              <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1.5 font-mono text-[11px]">
                {Object.entries(q.data.frontmatter).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="font-semibold text-[var(--color-muted)]">{k}</dt>
                    <dd className="min-w-0 break-all text-[var(--color-fg)]">{formatScalar(v)}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
          <div>
            <div className="mb-1 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
              body preview
            </div>
            <pre className="overflow-auto rounded border border-[var(--color-border)] bg-[var(--color-bg)] p-2 font-mono text-[10px] leading-relaxed text-[var(--color-fg)]">
              {q.data.body.slice(0, 4000)}
              {q.data.body.length > 4000 ? '\n…' : ''}
            </pre>
          </div>
        </>
      )}
    </div>
  )
}

// ---------- Resize handle ----------

function ResizeHandle() {
  const setInspectorWidth = useUiStore((s) => s.setInspectorWidth)
  // Track drag in a ref so we don't trigger re-renders on every mousemove.
  const draggingRef = useRef(false)

  const onPointerDown = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    draggingRef.current = true
    e.currentTarget.setPointerCapture(e.pointerId)
    document.body.style.cursor = 'col-resize'
    // Disable text selection while dragging.
    document.body.style.userSelect = 'none'
  }, [])

  const onPointerMove = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    if (!draggingRef.current) return
    // window.innerWidth - clientX = distance from right edge = new dock width.
    setInspectorWidth(window.innerWidth - e.clientX)
  }, [setInspectorWidth])

  const onPointerUp = useCallback((e: React.PointerEvent<HTMLDivElement>) => {
    if (!draggingRef.current) return
    draggingRef.current = false
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId)
    }
    document.body.style.cursor = ''
    document.body.style.userSelect = ''
  }, [])

  // Defensive: if the component unmounts mid-drag, clear the cursor.
  useEffect(() => () => {
    document.body.style.cursor = ''
    document.body.style.userSelect = ''
  }, [])

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize inspector"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerCancel={onPointerUp}
      className={cn(
        'group relative h-full w-1 shrink-0 cursor-col-resize bg-[var(--color-border)] transition-colors hover:bg-[var(--color-accent)]',
      )}
    >
      {/* Wider invisible hit-box so the grabber isn't pixel-perfect. */}
      <span
        aria-hidden
        className="absolute inset-y-0 -left-1.5 -right-1.5"
      />
    </div>
  )
}
