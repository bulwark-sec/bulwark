import { useEffect, useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { motion } from 'framer-motion'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import {
  AlertTriangle,
  ChevronRight,
  Copy,
  FileText,
  FolderOpen,
  Globe2,
  Key,
  Link2,
  Network,
  Search,
  ShieldAlert,
  Sparkles,
  StickyNote,
} from 'lucide-react'

import { apiGet } from '@/lib/api'
import { useEventStream } from '@/lib/ws'
import { isVaultMutationEvent, useUiStore } from '@/lib/store'
import { Card, CardTitle } from '@/components/ui/Card'
import { Badge, SeverityBadge, bandFromCvss } from '@/components/ui/Badge'
import { Pill } from '@/components/ui/Pill'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState } from '@/components/ui/EmptyState'
import { Button } from '@/components/ui/Button'
import { toast } from '@/components/ui/Toast'
import { cn } from '@/lib/cn'

type Engagement = { name: string; modified_at: number }
type TreeEntry = { rel: string; size: number; modified_at: number }
type FileBody = {
  rel: string
  frontmatter: Record<string, unknown>
  body: string
  raw: string
  body_warnings?: string[]
  body_complete?: boolean
}

// ----- Kind icons -----

const KIND_ICON: Record<string, React.ReactNode> = {
  hosts:    <Globe2 className="h-3.5 w-3.5" />,
  services: <Network className="h-3.5 w-3.5" />,
  findings: <ShieldAlert className="h-3.5 w-3.5" />,
  creds:    <Key className="h-3.5 w-3.5" />,
  notes:    <StickyNote className="h-3.5 w-3.5" />,
  root:     <FileText className="h-3.5 w-3.5" />,
}

const KIND_ORDER = ['findings', 'creds', 'hosts', 'services', 'notes', 'root']

export default function VaultPage() {
  // Selection is URL-driven (?engagement=...&rel=...) so that opening a
  // file plays nicely with workspace tabs and browser back/forward.
  const [searchParams, setSearchParams] = useSearchParams()
  const queryEngagement = searchParams.get('engagement')
  const selectedFile = searchParams.get('rel')
  const [search, setSearch] = useState('')

  const engagementsQ = useQuery({
    queryKey: ['engagements'],
    queryFn: () => apiGet<{ engagements: Engagement[] }>('/api/vault/engagements'),
  })

  const engagement = useMemo<string | null>(() => {
    if (queryEngagement) return queryEngagement
    const list = engagementsQ.data?.engagements ?? []
    if (list.length === 0) return null
    return [...list].sort((a, b) => b.modified_at - a.modified_at)[0].name
  }, [queryEngagement, engagementsQ.data])

  const treeQ = useQuery({
    queryKey: ['tree', engagement],
    queryFn: () =>
      apiGet<{ entries: TreeEntry[] }>(`/api/vault/engagements/${engagement}/tree`),
    enabled: !!engagement,
  })

  const setFocusedItem = useUiStore((s) => s.setFocusedItem)

  const selectFile = (rel: string | null) => {
    const next = new URLSearchParams(searchParams)
    // Always pin the engagement so the resulting URL is self-contained
    // (and the workspace tab id captures it).
    if (engagement) next.set('engagement', engagement)
    if (rel) next.set('rel', rel)
    else next.delete('rel')
    setSearchParams(next)
    // Mirror selection into the inspector so the right-side dock can
    // show frontmatter/body if the operator has it open.
    if (rel && engagement) {
      setFocusedItem({ kind: 'vault-file', data: { engagement, rel } })
    } else {
      setFocusedItem(null)
    }
  }

  const switchEngagement = (name: string) => {
    const next = new URLSearchParams(searchParams)
    if (name) next.set('engagement', name)
    else next.delete('engagement')
    // Different engagement → previous file is no longer valid.
    next.delete('rel')
    setSearchParams(next)
  }

  const fileQ = useQuery({
    queryKey: ['file', engagement, selectedFile],
    queryFn: () =>
      apiGet<FileBody>(
        `/api/vault/engagements/${engagement}/file?rel=${encodeURIComponent(selectedFile!)}`,
      ),
    enabled: !!engagement && !!selectedFile,
  })

  // Live refresh: while the engagement being viewed is the one currently
  // running, invalidate the tree/file queries when the agent writes a note
  // so findings appear without a manual reload. useEventStream keeps the WS
  // open here (it's otherwise only mounted on /run).
  useEventStream()
  const queryClient = useQueryClient()
  const liveEngagementId = useUiStore((s) => s.engagementId)
  const events = useUiStore((s) => s.events)
  const lastEvent = events.length ? events[events.length - 1] : null
  useEffect(() => {
    if (!lastEvent || !isVaultMutationEvent(lastEvent)) return
    if (!engagement || engagement !== liveEngagementId) return
    void queryClient.invalidateQueries({ queryKey: ['tree', engagement] })
    void queryClient.invalidateQueries({ queryKey: ['file', engagement] })
  }, [lastEvent, engagement, liveEngagementId, queryClient])

  const grouped = useMemo(() => groupByKind(treeQ.data?.entries ?? []), [treeQ.data])
  const filteredGrouped = useMemo(() => filterGrouped(grouped, search), [grouped, search])
  const totals = useMemo(() => countByKind(grouped), [grouped])

  // No engagements at all → onboard.
  if (engagementsQ.isSuccess && engagementsQ.data.engagements.length === 0) {
    return (
      <EmptyState
        icon={<FolderOpen className="h-10 w-10" />}
        title="Vault is empty"
        description="Spawn your first engagement from the Config page — its vault will appear here."
      />
    )
  }

  return (
    <div className="flex h-full flex-col gap-3">
      {/* Header */}
      <header className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-4xl font-bold tracking-[-0.03em]">Vault</h1>
          <div className="mt-0.5 text-xs text-[var(--color-muted)]">
            {engagement ? (
              <>browsing <span className="font-mono text-[var(--color-fg)]">{engagement}</span></>
            ) : 'pick an engagement to browse'}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <select
            value={engagement ?? ''}
            onChange={(e) => switchEngagement(e.target.value)}
            className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-1.5 text-sm"
          >
            <option value="">— pick engagement —</option>
            {[...(engagementsQ.data?.engagements ?? [])]
              .sort((a, b) => b.modified_at - a.modified_at)
              .map((e) => (
                <option key={e.name} value={e.name}>{e.name}</option>
              ))}
          </select>
        </div>
      </header>

      {/* Vault stats row */}
      {engagement && (
        <motion.div
          initial={{ opacity: 0, y: 4 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.2 }}
          className="flex flex-wrap gap-2"
        >
          {KIND_ORDER.filter((k) => totals[k]).map((k) => (
            <Pill key={k} tone="neutral">
              {KIND_ICON[k]} <span className="ml-1">{k}</span>
              <span className="ml-1 font-mono opacity-70">·{totals[k]}</span>
            </Pill>
          ))}
        </motion.div>
      )}

      <div className="flex min-h-0 flex-1 gap-3">
        {/* ===== TREE PANE ===== */}
        <aside className="flex w-72 shrink-0 flex-col gap-2">
          {/* search */}
          <div className="relative">
            <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[var(--color-muted)]" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="filter…"
              className="w-full rounded border border-[var(--color-border)] bg-[var(--color-panel)] py-1.5 pl-7 pr-2 text-xs"
            />
          </div>

          <div className="flex-1 overflow-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)] p-3">
            {!engagement ? (
              <div className="text-xs text-[var(--color-muted)]">pick an engagement first</div>
            ) : treeQ.isLoading ? (
              <div className="space-y-2">
                {[0,1,2,3,4].map((i) => <Skeleton key={i} className="h-4 w-full" />)}
              </div>
            ) : (
              <TreeView
                grouped={filteredGrouped}
                selectedFile={selectedFile}
                onSelect={selectFile}
              />
            )}
          </div>
        </aside>

        {/* ===== FILE VIEWER ===== */}
        <section className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)]">
          <Breadcrumb engagement={engagement} rel={selectedFile} />

          <div className="flex-1 overflow-auto p-6">
            {!engagement ? (
              <EmptyState icon={<FolderOpen className="h-8 w-8" />} title="Nothing to show yet" />
            ) : !selectedFile ? (
              <EmptyState
                icon={<FileText className="h-8 w-8" />}
                title="Select a file"
                description="Pick something from the tree on the left to view it here."
              />
            ) : fileQ.isLoading ? (
              <FileSkeleton />
            ) : fileQ.data ? (
              <FileView file={fileQ.data} />
            ) : null}
          </div>
        </section>
      </div>
    </div>
  )
}

// ----- Breadcrumb -----

function Breadcrumb({ engagement, rel }: { engagement: string | null; rel: string | null }) {
  if (!engagement || !rel) return null
  const parts = rel.split('/').filter(Boolean)
  const copy = async () => {
    try { await navigator.clipboard.writeText(rel); toast.success('Path copied') }
    catch { toast.error('Copy failed') }
  }
  return (
    <div className="flex items-center justify-between border-b border-[var(--color-border)] bg-[var(--color-panel-2)] px-4 py-2">
      <nav className="flex min-w-0 items-center gap-1 font-mono text-[11px] text-[var(--color-muted)]">
        <span className="shrink-0 text-[var(--color-fg)]">{engagement}</span>
        {parts.map((p, i) => (
          <span key={i} className="flex shrink-0 items-center gap-1">
            <ChevronRight className="h-3 w-3" />
            <span className={cn(i === parts.length - 1 && 'text-[var(--color-accent)]')}>{p}</span>
          </span>
        ))}
      </nav>
      <Button variant="ghost" size="sm" onClick={copy} leftIcon={<Copy className="h-3 w-3" />}>
        copy path
      </Button>
    </div>
  )
}

// ----- Tree -----

function TreeView({
  grouped, selectedFile, onSelect,
}: {
  grouped: Record<string, TreeEntry[]>
  selectedFile: string | null
  onSelect: (rel: string) => void
}) {
  const kinds = KIND_ORDER.filter((k) => grouped[k]).concat(
    Object.keys(grouped).filter((k) => !KIND_ORDER.includes(k)),
  )
  if (kinds.length === 0) {
    return <div className="text-xs text-[var(--color-muted)]">nothing matches</div>
  }
  return (
    <div className="space-y-3">
      {kinds.map((kind) => (
        <div key={kind}>
          <div className="mb-1.5 flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
            {KIND_ICON[kind] ?? <FileText className="h-3 w-3" />}
            {kind} <span className="opacity-60">({grouped[kind].length})</span>
          </div>
          <ul className="space-y-0.5">
            {grouped[kind].map((entry) => (
              <li key={entry.rel}>
                <button
                  type="button"
                  onClick={() => onSelect(entry.rel)}
                  className={cn(
                    'block w-full truncate rounded px-2 py-1 text-left font-mono text-[11px] transition-colors',
                    selectedFile === entry.rel
                      ? 'bg-[var(--color-accent)] text-[var(--color-on-accent)]'
                      : 'text-[var(--color-fg)] hover:bg-[var(--color-border)]',
                  )}
                  title={entry.rel}
                >
                  {entry.rel.split('/').pop()}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  )
}

// ----- File view -----

function FileView({ file }: { file: FileBody }) {
  const fm = file.frontmatter
  const cvss = typeof fm.cvss === 'number' ? fm.cvss : undefined
  const status = typeof fm.status === 'string' ? fm.status : undefined
  const title = typeof fm.title === 'string' ? fm.title : file.rel.split('/').pop() || file.rel
  const isChain = title.startsWith('[CHAIN]')
  const bodyWarnings = file.body_warnings ?? []

  return (
    <motion.article
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.18 }}
      className="space-y-4"
    >
      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-3 border-b border-[var(--color-border)] pb-3">
        <div className="min-w-0">
          <h2 className="flex items-center gap-2 text-lg font-bold">
            {isChain && <Link2 className="h-4 w-4 text-[var(--color-accent)]" />}
            {title}
          </h2>
          <div className="mt-0.5 font-mono text-[10px] text-[var(--color-muted)]">{file.rel}</div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {typeof cvss === 'number' && <SeverityBadge cvss={cvss} />}
          {status && <StatusBadge status={status} />}
          {typeof fm.cwe === 'string' && <Badge tone="info">{fm.cwe}</Badge>}
          {isChain && <Badge tone="accent">chain</Badge>}
          {bodyWarnings.length > 0 && <Badge tone="warning">body incomplete</Badge>}
        </div>
      </header>

      {/* Soft body-structure advisory — which report sections are missing. */}
      {bodyWarnings.length > 0 && (
        <div className="rounded-lg border border-[var(--color-border)] bg-[var(--color-panel-2)] p-3 text-xs">
          <div className="mb-1 flex items-center gap-1.5 font-medium text-[var(--color-fg)]">
            <AlertTriangle className="h-3.5 w-3.5" /> Body structure incomplete
          </div>
          <ul className="ml-5 list-disc space-y-0.5 text-[var(--color-muted)]">
            {bodyWarnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Frontmatter — pretty grid */}
      {Object.keys(fm).length > 0 && (
        <Card className="!p-3">
          <CardTitle icon={<Sparkles className="h-3 w-3" />}>frontmatter</CardTitle>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-3 gap-y-1.5 text-[11px]">
            {Object.entries(fm).map(([k, v]) => (
              <FrontmatterRow key={k} k={k} v={v} />
            ))}
          </dl>
        </Card>
      )}

      {/* Body markdown */}
      <div className="md">
        <ReactMarkdown remarkPlugins={[remarkGfm]}>{file.body}</ReactMarkdown>
      </div>
    </motion.article>
  )
}

function StatusBadge({ status }: { status: string }) {
  const tone: 'success' | 'warning' | 'danger' | 'neutral' =
    status === 'confirmed' ? 'success'
  : status === 'candidate' ? 'warning'
  : status === 'not_exploitable' ? 'neutral'
  : status === 'false_positive' ? 'danger'
  : 'neutral'
  return <Badge tone={tone}>{status}</Badge>
}

function FrontmatterRow({ k, v }: { k: string; v: unknown }) {
  return (
    <>
      <dt className="font-mono font-semibold text-[var(--color-muted)]">{k}</dt>
      <dd className="font-mono break-all text-[var(--color-fg)]">{formatValue(v)}</dd>
    </>
  )
}

function formatValue(v: unknown): string {
  if (v === null || v === undefined) return ''
  if (typeof v === 'string') return v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  return JSON.stringify(v)
}

// ----- Skeleton for file loading -----

function FileSkeleton() {
  return (
    <div className="space-y-4">
      <Skeleton className="h-6 w-2/3" />
      <Skeleton className="h-3 w-1/3" />
      <div className="space-y-2">
        {[0,1,2,3,4,5].map((i) => <Skeleton key={i} className="h-3 w-full" />)}
      </div>
    </div>
  )
}

// ----- Helpers -----

function groupByKind(entries: TreeEntry[]): Record<string, TreeEntry[]> {
  const out: Record<string, TreeEntry[]> = {}
  for (const e of entries) {
    const parts = e.rel.split('/')
    const kind = parts.length > 1 ? parts[0] : 'root'
    ;(out[kind] ??= []).push(e)
  }
  // For findings, sort by CVSS desc when filename pattern includes severity
  // hints; otherwise alphabetical. Same general rule for others.
  for (const k of Object.keys(out)) {
    out[k].sort((a, b) => a.rel.localeCompare(b.rel))
  }
  return out
}

function filterGrouped(
  grouped: Record<string, TreeEntry[]>, search: string,
): Record<string, TreeEntry[]> {
  if (!search.trim()) return grouped
  const q = search.toLowerCase()
  const out: Record<string, TreeEntry[]> = {}
  for (const [k, entries] of Object.entries(grouped)) {
    const match = entries.filter((e) => e.rel.toLowerCase().includes(q))
    if (match.length > 0) out[k] = match
  }
  return out
}

function countByKind(grouped: Record<string, TreeEntry[]>): Record<string, number> {
  const out: Record<string, number> = {}
  for (const [k, v] of Object.entries(grouped)) out[k] = v.length
  return out
}

// suppress unused-import warning if bandFromCvss isn't used elsewhere yet
void bandFromCvss
