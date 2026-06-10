import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { motion } from 'framer-motion'
import ReactMarkdown from 'react-markdown'
import remarkGfm from 'remark-gfm'
import {
  ArrowRight,
  BarChart3,
  CircleDollarSign,
  Crosshair,
  Cpu,
  Filter,
  LayoutGrid,
  ShieldCheck,
  Table,
  Trophy,
} from 'lucide-react'

import { apiGet } from '@/lib/api'
import { Card, CardTitle } from '@/components/ui/Card'
import { Badge, DifficultyBadge } from '@/components/ui/Badge'
import { Pill, type PillTone } from '@/components/ui/Pill'
import { Skeleton } from '@/components/ui/Skeleton'
import { EmptyState } from '@/components/ui/EmptyState'
import { Button } from '@/components/ui/Button'
import { cn } from '@/lib/cn'

type Run = { name: string; modified_at: number; box_count: number; has_summary: boolean }
type Box = {
  box: string; ip: string; difficulty: string; os: string; profile: string
  pwn_status: string; pwn_user: boolean; pwn_root: boolean
  steps?: number; budget_usd?: number; duration_s?: number; findings_total?: number
}
type View = 'table' | 'grid'

export default function BenchPage() {
  const [selectedRun, setSelectedRun] = useState<string | null>(null)
  const [compareA, setCompareA] = useState<string>('')
  const [compareB, setCompareB] = useState<string>('')
  const [view, setView] = useState<View>('grid')

  const runsQ = useQuery({
    queryKey: ['bench-runs'],
    queryFn: () => apiGet<{ runs: Run[] }>('/api/bench/runs'),
  })
  const runs = useMemo(() => {
    return [...(runsQ.data?.runs ?? [])].sort((a, b) => b.modified_at - a.modified_at)
  }, [runsQ.data])

  const effectiveRun = useMemo(() => selectedRun ?? runs[0]?.name ?? null, [selectedRun, runs])

  const summaryQ = useQuery({
    queryKey: ['bench-summary', effectiveRun],
    queryFn: () => apiGet<{ summary_md: string }>(`/api/bench/runs/${effectiveRun}/summary`),
    enabled: !!effectiveRun,
  })
  const boxesQ = useQuery({
    queryKey: ['bench-boxes', effectiveRun],
    queryFn: () => apiGet<{ boxes: Box[] }>(`/api/bench/runs/${effectiveRun}/boxes`),
    enabled: !!effectiveRun,
  })

  // Auto-preset "latest vs previous" for compare.
  const presetCompare = () => {
    if (runs.length >= 2) {
      setCompareA(runs[1].name)
      setCompareB(runs[0].name)
    }
  }

  const compareQ = useQuery({
    queryKey: ['bench-compare', compareA, compareB],
    queryFn: () =>
      apiGet<{ markdown: string }>(
        `/api/bench/compare?a=${encodeURIComponent(compareA)}&b=${encodeURIComponent(compareB)}`,
      ),
    enabled: !!compareA && !!compareB && compareA !== compareB,
  })

  if (runsQ.isSuccess && runs.length === 0) {
    return (
      <EmptyState
        icon={<BarChart3 className="h-10 w-10" />}
        title="No benchmark runs yet"
        description={
          <>Execute one with <code className="rounded bg-[var(--color-panel)] px-1 py-0.5 font-mono">bulwark bench run bench/boxes/htb-default.yaml</code>.</>
        }
      />
    )
  }

  return (
    <div className="space-y-6 pb-8">
      <header>
        <h1 className="text-4xl font-bold tracking-[-0.03em]">Bench</h1>
        <p className="mt-1 text-sm text-[var(--color-muted)]">
          Pwn-rate across HTB boxes — produced by{' '}
          <code className="rounded bg-[var(--color-panel)] px-1.5 py-0.5 font-mono">bulwark bench run</code>.
        </p>
      </header>

      {/* Run picker */}
      <section>
        <CardTitle icon={<LayoutGrid className="h-3.5 w-3.5" />}>Runs</CardTitle>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-3">
          {runs.map((r, i) => (
            <motion.button
              key={r.name}
              type="button"
              onClick={() => setSelectedRun(r.name)}
              initial={{ opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.18, delay: 0.03 * i }}
              whileHover={{ y: -2 }}
              className={cn(
                'rounded-lg border bg-[var(--color-panel)] p-3 text-left transition-[border-color,box-shadow]',
                effectiveRun === r.name
                  ? 'border-[var(--color-accent)] shadow-[0_0_30px_-14px_var(--color-accent)]'
                  : 'border-[var(--color-border)] hover:border-[var(--color-accent)]/60',
              )}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="font-mono text-xs font-semibold truncate text-[var(--color-fg)]" title={r.name}>
                  {r.name}
                </div>
                {r.has_summary && <Badge tone="info">summary</Badge>}
              </div>
              <div className="mt-2 flex items-center justify-between text-[10px] text-[var(--color-muted)]">
                <span>{new Date(r.modified_at * 1000).toLocaleString()}</span>
                <span className="font-mono">{r.box_count} box{r.box_count === 1 ? '' : 'es'}</span>
              </div>
            </motion.button>
          ))}
        </div>
      </section>

      {/* Box overview for selected run */}
      {effectiveRun && (
        <section>
          <div className="mb-2 flex items-center justify-between">
            <CardTitle icon={<Crosshair className="h-3.5 w-3.5" />}>
              Boxes in {effectiveRun}
            </CardTitle>
            <div className="flex items-center gap-1">
              <ToggleBtn active={view === 'grid'} onClick={() => setView('grid')} icon={<LayoutGrid className="h-3 w-3" />}>grid</ToggleBtn>
              <ToggleBtn active={view === 'table'} onClick={() => setView('table')} icon={<Table className="h-3 w-3" />}>table</ToggleBtn>
            </div>
          </div>

          {boxesQ.isLoading ? (
            <div className="space-y-2">
              {[0,1,2].map((i) => <Skeleton key={i} className="h-12 w-full" />)}
            </div>
          ) : boxesQ.data ? (
            <>
              {/* Aggregate panel */}
              <BenchAggregate boxes={boxesQ.data.boxes} />
              {/* Boxes */}
              {view === 'grid'
                ? <BoxesGrid boxes={boxesQ.data.boxes} />
                : <BoxesTable boxes={boxesQ.data.boxes} />}
            </>
          ) : null}
        </section>
      )}

      {/* Summary markdown */}
      {effectiveRun && (summaryQ.isLoading || summaryQ.data) && (
        <section>
          <CardTitle icon={<ShieldCheck className="h-3.5 w-3.5" />}>Summary</CardTitle>
          <Card>
            {summaryQ.isLoading ? (
              <Skeleton className="h-32 w-full" />
            ) : (
              <div className="md">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>
                  {summaryQ.data?.summary_md ?? ''}
                </ReactMarkdown>
              </div>
            )}
          </Card>
        </section>
      )}

      {/* Compare runs */}
      {runs.length >= 2 && (
        <section>
          <div className="mb-2 flex items-center justify-between">
            <CardTitle icon={<Filter className="h-3.5 w-3.5" />}>Compare two runs</CardTitle>
            <Button variant="ghost" size="sm" onClick={presetCompare}>
              latest vs previous
            </Button>
          </div>
          <Card>
            <div className="mb-3 flex items-center gap-2">
              <select
                value={compareA}
                onChange={(e) => setCompareA(e.target.value)}
                className="flex-1 rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-1.5 text-sm"
              >
                <option value="">— A —</option>
                {runs.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
              </select>
              <ArrowRight className="h-4 w-4 text-[var(--color-muted)]" />
              <select
                value={compareB}
                onChange={(e) => setCompareB(e.target.value)}
                className="flex-1 rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-1.5 text-sm"
              >
                <option value="">— B —</option>
                {runs.map((r) => <option key={r.name} value={r.name}>{r.name}</option>)}
              </select>
            </div>
            {compareQ.data ? (
              <div className="md">
                <ReactMarkdown remarkPlugins={[remarkGfm]}>{compareQ.data.markdown}</ReactMarkdown>
              </div>
            ) : compareQ.isLoading ? (
              <Skeleton className="h-24 w-full" />
            ) : (
              <div className="text-xs text-[var(--color-muted)]">
                Pick two different runs to see the delta.
              </div>
            )}
          </Card>
        </section>
      )}
    </div>
  )
}

// ----- Aggregate -----

function BenchAggregate({ boxes }: { boxes: Box[] }) {
  // Empty run (just spun up, no box completed yet) — show a clear
  // "no data" tile instead of computing 0/1 = 0% root rate which looks
  // like a real failure.
  if (boxes.length === 0) {
    return (
      <Card className="mb-3 !p-4">
        <div className="text-center text-sm text-[var(--color-muted)]">
          no boxes completed yet — stats appear here as runs finish.
        </div>
      </Card>
    )
  }
  const total = boxes.length
  const root = boxes.filter((b) => b.pwn_root).length
  const user = boxes.filter((b) => b.pwn_user || b.pwn_root).length
  const totalCost = boxes.reduce((s, b) => s + (b.budget_usd ?? 0), 0)
  const totalSteps = boxes.reduce((s, b) => s + (b.steps ?? 0), 0)
  const totalFindings = boxes.reduce((s, b) => s + (b.findings_total ?? 0), 0)
  const rootRate = (root / total) * 100
  const userRate = (user / total) * 100
  return (
    <Card accent={rootRate > 50} className="mb-3 !p-4">
      <div className="grid grid-cols-2 gap-4 md:grid-cols-5">
        <RateCircle label="root rate" pct={rootRate} icon={<Trophy className="h-3.5 w-3.5" />} />
        <RateCircle label="user rate" pct={userRate} icon={<ShieldCheck className="h-3.5 w-3.5" />} />
        <BigStat label="findings" value={totalFindings} icon={<Crosshair className="h-3.5 w-3.5" />} />
        <BigStat label="total cost" value={`$${totalCost.toFixed(2)}`} icon={<CircleDollarSign className="h-3.5 w-3.5" />} />
        <BigStat label="total steps" value={totalSteps} icon={<Cpu className="h-3.5 w-3.5" />} />
      </div>
    </Card>
  )
}

function RateCircle({ label, pct, icon }: { label: string; pct: number; icon: React.ReactNode }) {
  const clamped = Math.max(0, Math.min(100, pct))
  const c = 30
  const circ = 2 * Math.PI * c
  const offset = circ - (clamped / 100) * circ
  const color = clamped >= 60 ? 'var(--color-success, #10b981)' : clamped >= 30 ? '#f59e0b' : 'var(--color-accent)'
  return (
    <div className="flex items-center gap-3">
      <svg width="72" height="72" viewBox="0 0 72 72">
        <circle cx="36" cy="36" r={c} stroke="var(--color-border)" strokeWidth="6" fill="none" />
        <motion.circle
          cx="36" cy="36" r={c}
          stroke={color} strokeWidth="6" fill="none" strokeLinecap="round"
          strokeDasharray={circ}
          initial={{ strokeDashoffset: circ }}
          animate={{ strokeDashoffset: offset }}
          transition={{ duration: 0.6, ease: 'easeOut' }}
          transform="rotate(-90 36 36)"
        />
        <text x="36" y="40" textAnchor="middle" className="fill-current text-[12px] font-bold" fill="var(--color-fg)">
          {Math.round(clamped)}%
        </text>
      </svg>
      <div>
        <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
          <span>{icon}</span>
          {label}
        </div>
      </div>
    </div>
  )
}

function BigStat({ label, value, icon }: { label: string; value: string | number; icon: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-1 text-[10px] font-semibold uppercase tracking-wider text-[var(--color-muted)]">
        <span className="text-[var(--color-accent)]">{icon}</span>
        {label}
      </div>
      <div className="mt-0.5 font-mono text-xl font-bold text-[var(--color-fg)]">{value}</div>
    </div>
  )
}

// ----- View toggle -----

function ToggleBtn({ active, onClick, icon, children }: {
  active: boolean; onClick: () => void; icon: React.ReactNode; children: React.ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1 rounded px-2 py-1 text-[10px] font-semibold uppercase tracking-wider transition-colors',
        active
          ? 'bg-[var(--color-accent)] text-[var(--color-on-accent)]'
          : 'text-[var(--color-muted)] hover:bg-[var(--color-border)] hover:text-[var(--color-fg)]',
      )}
    >
      {icon}{children}
    </button>
  )
}

// ----- Boxes (grid) -----

function BoxesGrid({ boxes }: { boxes: Box[] }) {
  return (
    <div className="grid grid-cols-1 gap-2 md:grid-cols-2 lg:grid-cols-3">
      {boxes.map((b, i) => (
        <motion.div
          key={b.box}
          initial={{ opacity: 0, y: 6 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.15, delay: 0.02 * i }}
        >
          <BoxCard box={b} />
        </motion.div>
      ))}
    </div>
  )
}

function BoxCard({ box: b }: { box: Box }) {
  const pwnTone = pwnStatusTone(b.pwn_status)
  return (
    <Card className="!p-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="truncate font-mono text-sm font-semibold text-[var(--color-fg)]">{b.box}</div>
          <div className="font-mono text-[10px] text-[var(--color-muted)]">{b.ip}</div>
        </div>
        <Pill tone={pwnTone} dot>
          {b.pwn_status.replace(/_/g, ' ')}
        </Pill>
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1.5">
        <DifficultyBadge value={b.difficulty} />
        <Badge tone="neutral">{b.os}</Badge>
        <Badge tone="neutral">{b.profile}</Badge>
      </div>
      <div className="mt-2 grid grid-cols-3 gap-2 text-[10px]">
        <SmallStat label="steps" value={b.steps ?? '—'} />
        <SmallStat label="$" value={b.budget_usd != null ? `${b.budget_usd.toFixed(2)}` : '—'} />
        <SmallStat label="findings" value={b.findings_total ?? '—'} />
      </div>
    </Card>
  )
}

function SmallStat({ label, value }: { label: string; value: string | number }) {
  return (
    <div className="rounded bg-[var(--color-bg)] px-2 py-1 text-center">
      <div className="text-[9px] uppercase tracking-wider text-[var(--color-muted)]">{label}</div>
      <div className="font-mono text-xs text-[var(--color-fg)]">{value}</div>
    </div>
  )
}

// ----- Boxes (table) -----

function BoxesTable({ boxes }: { boxes: Box[] }) {
  return (
    <Card className="!p-0">
      <table className="w-full text-xs">
        <thead className="border-b border-[var(--color-border)] bg-[var(--color-panel-2)] text-[10px] uppercase tracking-wider text-[var(--color-muted)]">
          <tr>
            <th className="px-3 py-2 text-left">Box</th>
            <th className="px-3 py-2 text-left">Difficulty</th>
            <th className="px-3 py-2 text-left">OS</th>
            <th className="px-3 py-2 text-left">Pwn</th>
            <th className="px-3 py-2 text-right">Steps</th>
            <th className="px-3 py-2 text-right">$</th>
            <th className="px-3 py-2 text-right">Findings</th>
          </tr>
        </thead>
        <tbody>
          {boxes.map((b) => (
            <tr key={b.box} className="border-b border-[var(--color-border)] last:border-0 hover:bg-[var(--color-panel-2)]/60">
              <td className="px-3 py-2 font-mono">{b.box}</td>
              <td className="px-3 py-2"><DifficultyBadge value={b.difficulty} /></td>
              <td className="px-3 py-2 text-[var(--color-muted)]">{b.os}</td>
              <td className="px-3 py-2">
                <Pill tone={pwnStatusTone(b.pwn_status)} dot>
                  {b.pwn_status.replace(/_/g, ' ')}
                </Pill>
              </td>
              <td className="px-3 py-2 text-right font-mono">{b.steps ?? '—'}</td>
              <td className="px-3 py-2 text-right font-mono">
                {b.budget_usd != null ? b.budget_usd.toFixed(2) : '—'}
              </td>
              <td className="px-3 py-2 text-right font-mono">{b.findings_total ?? '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

function pwnStatusTone(status: string): PillTone {
  if (status === 'root_full') return 'success'
  if (status === 'user_only') return 'warning'
  if (status === 'box_down' || status === 'box_error') return 'neutral'
  if (status === 'no_foothold') return 'danger'
  return 'info'
}
