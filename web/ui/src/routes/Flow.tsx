// Flow — the agent activity graph.
//
// A central AGENT hub with one node per action the agent took (every
// `tool.call`), wired back to the hub. Nodes cluster by tool around the
// centre with organic jitter, so the picture is a real, free-form graph of
// "what the agent did", building itself live as events stream in — not a
// rigid Sankey. All derived purely from the live `events` store.

import { useMemo, useState } from 'react'
import { motion } from 'framer-motion'
import { Link2 } from 'lucide-react'

import { Card, CardTitle } from '@/components/ui/Card'
import { EmptyState } from '@/components/ui/EmptyState'
import { Pill } from '@/components/ui/Pill'
import { useUiStore, type EventRecord } from '@/lib/store'
import { useEventStream } from '@/lib/ws'
import { cn } from '@/lib/cn'

// ---------- Tool categories (cluster the action nodes) ----------

type CatKey = 'recon' | 'http' | 'exploit' | 'vault-write' | 'vault-query' | 'other'

const CATS: readonly { key: CatKey; label: string; members: readonly string[] }[] = [
  { key: 'recon',       label: 'Recon',      members: ['recon', 'scan_low_hanging_files', 'cve_lookup'] },
  { key: 'http',        label: 'HTTP',       members: ['http', 'js_recon_extract', 'auth_state_compare', 'login', 'logout'] },
  { key: 'exploit',     label: 'Exploit',    members: ['sqlmap_run', 'dir_brute', 'hydra_brute', 'run_playbook', 'jwt_inspect', 'jwt_forge', 'crack_hash', 'payload_gen'] },
  { key: 'vault-write', label: 'Vault write', members: ['write_note', 'update_note'] },
  { key: 'vault-query', label: 'Vault read',  members: ['read_note', 'list_notes', 'search_vault', 'vault_summary', 'recall', 'recall_past_attacks'] },
  { key: 'other',       label: 'Other',      members: [] },
]

const CAT_BY_NAME = new Map<string, CatKey>(
  CATS.flatMap((c) => c.members.map((m) => [m, c.key] as const)),
)

function catFor(name: string): CatKey {
  return CAT_BY_NAME.get(name) ?? 'other'
}

function argPreview(e: EventRecord): string {
  const a = e.args
  if (a && typeof a === 'object') {
    if (typeof a.kind === 'string') return a.kind
    if (typeof a.target === 'string') return a.target
    if (typeof a.url === 'string') return a.url
    if (typeof a.rel === 'string') return a.rel
    if (typeof a.method === 'string') return a.method
  }
  return ''
}

// ---------- Vault buckets (for the analytics breakdown) ----------

type BucketKey = 'hosts' | 'services' | 'findings' | 'creds' | 'notes'

const BUCKETS: readonly { key: BucketKey; label: string }[] = [
  { key: 'findings', label: 'Findings' },
  { key: 'creds', label: 'Creds' },
  { key: 'hosts', label: 'Hosts' },
  { key: 'services', label: 'Services' },
  { key: 'notes', label: 'Notes' },
]

const WRITE_TOOLS = new Set<string>(['write_note', 'update_note'])
const BUCKET_KEYS = new Set<string>(BUCKETS.map((b) => b.key))

function bucketFromKind(kind: unknown): BucketKey | null {
  if (typeof kind !== 'string') return null
  const k = kind.toLowerCase()
  if (k === 'finding' || k === 'findings') return 'findings'
  if (k === 'host' || k === 'hosts') return 'hosts'
  if (k === 'service' || k === 'services') return 'services'
  if (k === 'credential' || k === 'creds' || k === 'credentials') return 'creds'
  if (k === 'note' || k === 'notes') return 'notes'
  if (BUCKET_KEYS.has(k)) return k as BucketKey
  return null
}

function bucketOf(e: EventRecord): BucketKey | null {
  const a = e.args
  if (a && typeof a === 'object') {
    const byKind = bucketFromKind(a.kind)
    if (byKind) return byKind
    if (typeof a.rel === 'string') return bucketFromKind(a.rel.split('/')[0])
  }
  return null
}

// ---------- Derivation ----------

type Action = { id: number; cat: CatKey; name: string; detail: string }

// Cap rendered nodes so a long engagement stays a legible constellation
// rather than thousands of overlapping dots. Counts below are over ALL
// actions; only the most recent MAX_NODES are drawn.
const MAX_NODES = 96

type Derived = {
  shown: Action[]
  total: number
  hidden: number
  counts: Record<CatKey, number>
  last: Record<CatKey, string | null>
  latestId: number | null
  // analytics
  vault: Record<BucketKey, number>
  notesTotal: number
  spentUsd: number
  budgetUsd: number
  step: number
  maxSteps: number
  phase: string | null
  spendSeries: number[]
}

function emptyCounts(): Record<CatKey, number> {
  return Object.fromEntries(CATS.map((c) => [c.key, 0])) as Record<CatKey, number>
}

function emptyVault(): Record<BucketKey, number> {
  return Object.fromEntries(BUCKETS.map((b) => [b.key, 0])) as Record<BucketKey, number>
}

function num(v: unknown): number | null {
  const n = typeof v === 'number' ? v : typeof v === 'string' ? Number(v) : NaN
  return Number.isFinite(n) ? n : null
}

function derive(events: EventRecord[]): Derived {
  const actions: Action[] = []
  const vault = emptyVault()
  const spendSeries: number[] = []
  let spentUsd = 0
  let budgetUsd = 0
  let step = 0
  let maxSteps = 0
  let phase: string | null = null

  for (const e of events) {
    const t = String(e.type)
    if (t === 'tool.call') {
      const name = String(e.name ?? '')
      if (!name) continue
      actions.push({ id: e._id, cat: catFor(name), name, detail: argPreview(e) })
      if (WRITE_TOOLS.has(name)) {
        const b = bucketOf(e)
        if (b) vault[b] += 1
      }
    } else if (t === 'budget.spent') {
      const s = num(e.spent_usd)
      const b = num(e.budget_usd)
      if (s !== null) { spentUsd = s; spendSeries.push(s) }
      if (b !== null) budgetUsd = b
    } else if (t === 'step.start') {
      const s = num(e.step)
      const m = num(e.max_steps)
      if (s !== null) step = s
      if (m !== null) maxSteps = m
    } else if (t === 'race.phase') {
      if (typeof e.phase === 'string') phase = e.phase
    }
  }

  const counts = emptyCounts()
  const last: Record<CatKey, string | null> = Object.fromEntries(
    CATS.map((c) => [c.key, null]),
  ) as Record<CatKey, string | null>
  for (const a of actions) {
    counts[a.cat] += 1
    last[a.cat] = a.name
  }
  const hidden = Math.max(0, actions.length - MAX_NODES)
  const shown = hidden > 0 ? actions.slice(actions.length - MAX_NODES) : actions
  const latestId = actions.length ? actions[actions.length - 1].id : null
  const notesTotal = BUCKETS.reduce((s, b) => s + vault[b.key], 0)

  return {
    shown, total: actions.length, hidden, counts, last, latestId,
    vault, notesTotal, spentUsd, budgetUsd, step, maxSteps, phase, spendSeries,
  }
}

// ---------- Radial layout ----------

const W = 900
const H = 620
const CX = W / 2
const CY = H / 2
const CENTER_R = 42
const NODE_R = 8.5
const R0 = 132 // first ring radius
const RING_GAP = 64
const PER_RING = 7
const SECTOR_FILL = 0.66 // fraction of a tool's angular sector its nodes use

// Deterministic [0,1) from an integer — stable jitter that never reshuffles
// across renders (positions depend only on the action's id + index).
function hash01(n: number): number {
  const x = Math.sin(n * 127.1) * 43758.5453
  return x - Math.floor(x)
}

type Placed = Action & { x: number; y: number }
type Anchor = { cat: CatKey; x: number; y: number; count: number }

function layout(shown: Action[]) {
  const order: CatKey[] = []
  const groups = new Map<CatKey, Action[]>()
  for (const a of shown) {
    if (!groups.has(a.cat)) {
      groups.set(a.cat, [])
      order.push(a.cat)
    }
    groups.get(a.cat)!.push(a)
  }
  const n = Math.max(1, order.length)

  const placed: Placed[] = []
  const anchors: Anchor[] = []

  // Each tool owns an equal angular sector; its nodes stay inside it (minus a
  // gap), so clusters never bleed into each other. Within a sector, nodes
  // spread across rings outward from the hub.
  const sectorW = ((2 * Math.PI) / n) * SECTOR_FILL

  order.forEach((cat, ci) => {
    const base = ((-90 + (360 * ci) / n) * Math.PI) / 180
    const arr = groups.get(cat)!
    arr.forEach((a, j) => {
      const ring = Math.floor(j / PER_RING)
      const p = j % PER_RING
      const ringCount = Math.min(PER_RING, arr.length - ring * PER_RING)
      const frac = ringCount > 1 ? p / (ringCount - 1) - 0.5 : 0
      const jA = (hash01(a.id) * 2 - 1) * 0.04
      const jR = (hash01(a.id * 7.3) * 2 - 1) * 12
      const ang = base + frac * sectorW + jA
      const rad = R0 + ring * RING_GAP + jR
      placed.push({ ...a, x: CX + rad * Math.cos(ang), y: CY + rad * Math.sin(ang) })
    })
    const maxRing = Math.floor((arr.length - 1) / PER_RING)
    const rad = R0 + maxRing * RING_GAP + 40
    anchors.push({ cat, x: CX + rad * Math.cos(base), y: CY + rad * Math.sin(base), count: arr.length })
  })

  return { placed, anchors }
}

// Center → node, gently bowed so the wiring feels organic, not spoked.
function edgePath(x: number, y: number): string {
  const mx = (CX + x) / 2
  const my = (CY + y) / 2
  const dx = x - CX
  const dy = y - CY
  const bow = 0.1
  const cxp = mx - dy * bow
  const cyp = my + dx * bow
  return `M ${CX} ${CY} Q ${cxp} ${cyp} ${x} ${y}`
}

const CAT_LABEL = new Map<CatKey, string>(CATS.map((c) => [c.key, c.label]))

// ---------- Page ----------

export default function FlowPage() {
  useEventStream()
  const events = useUiStore((s) => s.events)
  const engagementId = useUiStore((s) => s.engagementId)
  const d = useMemo(() => derive(events), [events])

  if (!engagementId) {
    return (
      <EmptyState
        icon={<Link2 className="h-10 w-10" />}
        title="No engagement yet"
        description="Start a run and the activity graph draws itself here — one node per action the agent takes, wired to the centre."
      />
    )
  }

  return (
    <div className="flex h-full flex-col gap-4">
      <header className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-3xl font-bold uppercase tracking-[-0.02em]">Flow</h1>
          <div className="mt-1 text-xs uppercase tracking-[0.12em] text-[var(--color-muted)]">
            Agent activity graph ·{' '}
            <span className="font-mono normal-case text-[var(--color-fg)]">{engagementId.slice(0, 24)}</span>
          </div>
        </div>
        <Pill tone="info" dot>
          {d.total} action{d.total === 1 ? '' : 's'}
        </Pill>
      </header>

      <div className="grid min-h-0 flex-1 grid-cols-1 grid-rows-1 gap-4 lg:grid-cols-[1fr_280px]">
        <Card className="!p-0 overflow-hidden">
          {d.total === 0 ? (
            <div className="flex h-full items-center justify-center p-8 text-center">
              <div>
                <div className="text-sm font-medium text-[var(--color-fg)]">No actions yet</div>
                <div className="mt-1 max-w-xs text-xs text-[var(--color-muted)]">
                  Each tool call the agent makes appears as a node wired to the centre.
                </div>
              </div>
            </div>
          ) : (
            <Graph d={d} />
          )}
        </Card>

        <Analytics d={d} />
      </div>
    </div>
  )
}

// ---------- Right-column analytics ----------

function Analytics({ d }: { d: Derived }) {
  const budgetPct = d.budgetUsd > 0 ? Math.min(100, (d.spentUsd / d.budgetUsd) * 100) : 0
  const stepPct = d.maxSteps > 0 ? Math.min(100, (d.step / d.maxSteps) * 100) : 0
  const toolMax = Math.max(1, ...CATS.map((c) => d.counts[c.key]))
  const vaultMax = Math.max(1, ...BUCKETS.map((b) => d.vault[b.key]))
  const activeTools = CATS.filter((c) => d.counts[c.key] > 0)
  const activeBuckets = BUCKETS.filter((b) => d.vault[b.key] > 0)

  return (
    <div className="flex min-h-0 flex-col gap-3 overflow-auto pr-0.5">
      {/* KPI grid */}
      <Card>
        <div className="grid grid-cols-2 gap-px overflow-hidden rounded-md bg-[var(--color-border)]">
          <Stat label="Actions" value={d.total} />
          <Stat label="Notes" value={d.notesTotal} />
          <Stat label="Findings" value={d.vault.findings} />
          <Stat label="Creds" value={d.vault.creds} />
        </div>
      </Card>

      {/* Budget */}
      {(d.budgetUsd > 0 || d.spentUsd > 0) && (
        <Card>
          <CardTitle>Budget</CardTitle>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="font-mono text-xl font-bold tabular-nums text-[var(--color-fg)]">
              ${d.spentUsd.toFixed(2)}
            </span>
            {d.budgetUsd > 0 && (
              <span className="font-mono text-xs tabular-nums text-[var(--color-muted)]">
                / ${d.budgetUsd.toFixed(2)}
              </span>
            )}
            <span className="ml-auto font-mono text-xs tabular-nums text-[var(--color-muted)]">
              {Math.round(budgetPct)}%
            </span>
          </div>
          <Meter pct={budgetPct} className="mt-2" />
          {d.spendSeries.length > 1 && <Sparkline series={d.spendSeries} className="mt-3" />}
        </Card>
      )}

      {/* Progress */}
      {d.maxSteps > 0 && (
        <Card>
          <CardTitle>Progress</CardTitle>
          <div className="mt-1 flex items-baseline gap-1.5">
            <span className="font-mono text-xl font-bold tabular-nums text-[var(--color-fg)]">{d.step}</span>
            <span className="font-mono text-xs tabular-nums text-[var(--color-muted)]">/ {d.maxSteps} steps</span>
            {d.phase && (
              <span className="ml-auto rounded bg-[var(--color-panel-2)] px-1.5 py-0.5 text-[10px] uppercase tracking-[0.08em] text-[var(--color-muted)]">
                {d.phase}
              </span>
            )}
          </div>
          <Meter pct={stepPct} className="mt-2" />
        </Card>
      )}

      {/* Activity by tool */}
      {activeTools.length > 0 && (
        <Card>
          <CardTitle>Activity by tool</CardTitle>
          <div className="mt-2 space-y-2">
            {activeTools.map((c) => (
              <BarRow key={c.key} label={c.label} value={d.counts[c.key]} max={toolMax} />
            ))}
          </div>
        </Card>
      )}

      {/* Vault breakdown */}
      {activeBuckets.length > 0 && (
        <Card>
          <CardTitle>Vault</CardTitle>
          <div className="mt-2 space-y-2">
            {activeBuckets.map((b) => (
              <BarRow key={b.key} label={b.label} value={d.vault[b.key]} max={vaultMax} />
            ))}
          </div>
        </Card>
      )}

      {d.hidden > 0 && (
        <div className="px-1 pb-1 text-[10px] uppercase tracking-[0.08em] text-[var(--color-muted)]">
          Graph shows latest {MAX_NODES} of {d.total}
        </div>
      )}
    </div>
  )
}

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="bg-[var(--color-panel)] p-3">
      <div className="font-mono text-2xl font-bold tabular-nums leading-none text-[var(--color-fg)]">{value}</div>
      <div className="mt-1.5 text-[10px] uppercase tracking-[0.1em] text-[var(--color-muted)]">{label}</div>
    </div>
  )
}

function Meter({ pct, className }: { pct: number; className?: string }) {
  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-[var(--color-border)]', className)}>
      <div
        className="h-full rounded-full bg-[var(--color-fg)]"
        style={{ width: `${Math.max(pct > 0 ? 3 : 0, pct)}%`, opacity: 0.92 }}
      />
    </div>
  )
}

function BarRow({ label, value, max }: { label: string; value: number; max: number }) {
  const pct = max > 0 ? Math.min(100, (value / max) * 100) : 0
  return (
    <div className="flex items-center gap-2">
      <span className="w-[84px] shrink-0 truncate text-[11px] uppercase tracking-[0.04em] text-[var(--color-muted)]">{label}</span>
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-[var(--color-border)]">
        <div className="h-full rounded-full bg-[var(--color-fg)]" style={{ width: `${Math.max(3, pct)}%`, opacity: 0.85 }} />
      </div>
      <span className="w-6 shrink-0 text-right font-mono text-[11px] tabular-nums text-[var(--color-fg)]">{value}</span>
    </div>
  )
}

function Sparkline({ series, className }: { series: number[]; className?: string }) {
  const w = 220
  const h = 34
  const max = Math.max(...series, 1)
  const pts = series.map((v, i) => {
    const x = series.length > 1 ? (i / (series.length - 1)) * w : 0
    const y = h - (v / max) * (h - 2) - 1
    return [x, y] as const
  })
  const line = pts.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ')
  const area = `0,${h} ${line} ${w},${h}`
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className={cn('h-8 w-full', className)} preserveAspectRatio="none">
      <polygon points={area} fill="var(--color-fg)" fillOpacity={0.08} />
      <polyline points={line} fill="none" stroke="var(--color-fg)" strokeOpacity={0.7} strokeWidth={1.5} strokeLinejoin="round" />
    </svg>
  )
}

// ---------- The graph ----------

function Graph({ d }: { d: Derived }) {
  const L = useMemo(() => layout(d.shown), [d.shown])
  const [hover, setHover] = useState<number | null>(null)

  return (
    <svg viewBox={`0 0 ${W} ${H}`} className="h-full w-full" preserveAspectRatio="xMidYMid meet">
      <defs>
        <radialGradient id="flow-hub" cx="50%" cy="40%" r="65%">
          <stop offset="0%" stopColor="var(--color-fg)" stopOpacity="1" />
          <stop offset="100%" stopColor="var(--color-fg)" stopOpacity="0.78" />
        </radialGradient>
        <filter id="flow-glow" x="-80%" y="-80%" width="260%" height="260%">
          <feGaussianBlur stdDeviation="3" result="b" />
          <feMerge>
            <feMergeNode in="b" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Edges: centre → each action node */}
      {L.placed.map((p) => {
        const isLatest = p.id === d.latestId
        const lit = hover === p.id || isLatest
        return (
          <path
            key={`e-${p.id}`}
            d={edgePath(p.x, p.y)}
            fill="none"
            stroke="var(--color-fg)"
            strokeOpacity={lit ? 0.55 : 0.14}
            strokeWidth={lit ? 1.4 : 1}
            style={{ transition: 'stroke-opacity 0.15s ease' }}
          />
        )
      })}

      {/* Cluster anchor labels */}
      {L.anchors.map((a) => (
        <text
          key={`a-${a.cat}`}
          x={a.x}
          y={a.y}
          textAnchor="middle"
          className="fill-[var(--color-muted)] text-[11px] font-semibold uppercase"
          style={{ letterSpacing: '0.1em' }}
        >
          {CAT_LABEL.get(a.cat)}
        </text>
      ))}

      {/* Action nodes */}
      {L.placed.map((p, i) => {
        const isLatest = p.id === d.latestId
        const isHover = hover === p.id
        const r = isLatest ? NODE_R + 3 : NODE_R
        return (
          <motion.g
            key={p.id}
            initial={{ opacity: 0, scale: 0.2 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={{ duration: 0.35, delay: Math.min(i * 0.004, 0.4), ease: 'easeOut' }}
            style={{ transformOrigin: `${p.x}px ${p.y}px` }}
            onMouseEnter={() => setHover(p.id)}
            onMouseLeave={() => setHover(null)}
          >
            <circle
              cx={p.x}
              cy={p.y}
              r={r}
              fill="var(--color-panel)"
              stroke="var(--color-fg)"
              strokeOpacity={isLatest || isHover ? 0.95 : 0.45}
              strokeWidth={1.4}
              filter={isLatest ? 'url(#flow-glow)' : undefined}
            />
            <circle cx={p.x} cy={p.y} r={r * 0.4} fill="var(--color-fg)" fillOpacity={isLatest || isHover ? 0.9 : 0.45} />
            {(isHover || isLatest) && (
              <text
                x={p.x}
                y={p.y - r - 6}
                textAnchor="middle"
                className="fill-[var(--color-fg)] font-mono text-[10px]"
              >
                {p.name}
                {p.detail ? ` · ${p.detail}` : ''}
              </text>
            )}
            <title>{`${p.name}${p.detail ? ` · ${p.detail}` : ''}`}</title>
          </motion.g>
        )
      })}

      {/* Central hub */}
      <motion.circle
        key={`hub-${d.latestId ?? 'none'}`}
        cx={CX}
        cy={CY}
        r={CENTER_R}
        fill="url(#flow-hub)"
        animate={{ scale: [1, 1.06, 1] }}
        transition={{ duration: 0.5, ease: 'easeOut' }}
        style={{ transformOrigin: `${CX}px ${CY}px` }}
        filter="url(#flow-glow)"
      />
      <text x={CX} y={CY + 1} textAnchor="middle" className="fill-[var(--color-on-accent)] text-[12px] font-bold uppercase" style={{ letterSpacing: '0.1em' }}>
        Agent
      </text>
      <text x={CX} y={CY + 16} textAnchor="middle" className="fill-[var(--color-on-accent)] font-mono text-[10px]" style={{ opacity: 0.75 }}>
        {d.total}
      </text>
    </svg>
  )
}
