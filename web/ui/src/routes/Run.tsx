import { useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { AnimatePresence, motion } from 'framer-motion'
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  ChevronRight,
  Clock,
  CircleDollarSign,
  Cog,
  Download,
  Eraser,
  Folder,
  Gauge,
  Hammer,
  Link2,
  Loader2,
  Pause,
  PlayCircle,
  Search,
  ShieldAlert,
  Sparkles,
  Square,
  Target,
  Wrench,
  Zap,
} from 'lucide-react'

import { apiGet, apiPost } from '@/lib/api'
import { useUiStore, type EventRecord } from '@/lib/store'
import {
  EVENT_FILTERS, collectFindings, deriveStats, filterEvents,
  type EventFilter, type FindingHint,
} from '@/routes/run-derive'
import { useEventStream, type WsStatus } from '@/lib/ws'
import { Card, CardTitle } from '@/components/ui/Card'
import { Pill, type PillTone } from '@/components/ui/Pill'
import { EmptyState } from '@/components/ui/EmptyState'
import { Button } from '@/components/ui/Button'
import { toast } from '@/components/ui/Toast'
import { cn } from '@/lib/cn'

type EngagementStatus = {
  id: string
  state: 'starting' | 'ready' | 'running' | 'done' | 'failed'
  started_at: number
  finished_at?: number
  vault_dir?: string
  error?: string
  error_type?: string
}

type DemoResponse = { engagement_id: string }

async function startDemoEngagement(): Promise<string> {
  const resp = await apiPost<DemoResponse>('/api/engagements/demo', {})
  return resp.engagement_id
}

/**
 * Send a pause/resume/stop signal to a live engagement. The backend
 * sets a cooperative flag the AgentLoop checks at top-of-iteration —
 * the effect can take up to ~30s to be observable in the event stream.
 */
async function controlEngagement(
  engagementId: string, action: 'pause' | 'resume' | 'stop',
): Promise<void> {
  await apiPost(`/api/engagements/${encodeURIComponent(engagementId)}/${action}`, {})
}

/**
 * Derive the current pause state from the event log. The loop emits
 * session.paused / session.resumed / session.stopped events; the most
 * recent of those decides whether the engagement is parked. session.
 * stopped is terminal — once seen, the engagement is done.
 */
function derivePauseState(events: EventRecord[]): {
  paused: boolean
  stopped: boolean
} {
  // Walk newest → oldest, take the first matching event.
  for (let i = events.length - 1; i >= 0; i--) {
    const t = events[i].type
    if (t === 'session.stopped') return { paused: false, stopped: true }
    if (t === 'session.paused')  return { paused: true,  stopped: false }
    if (t === 'session.resumed') return { paused: false, stopped: false }
  }
  return { paused: false, stopped: false }
}

export default function RunPage() {
  const wsStatus = useEventStream()
  const events = useUiStore((s) => s.events)
  const engagementId = useUiStore((s) => s.engagementId)
  const setEngagementId = useUiStore((s) => s.setEngagementId)
  const clearEvents = useUiStore((s) => s.clearEvents)
  const [demoLoading, setDemoLoading] = useState(false)
  const [controlBusy, setControlBusy] = useState<null | 'pause' | 'resume' | 'stop'>(null)

  /**
   * Send a pause/resume/stop signal. Optimistic — we don't wait for the
   * loop to actually park itself (that can take ~30s for the current
   * step to finish); the UI shows the pending state and the events
   * stream confirms when the loop actually transitions.
   */
  const onControl = async (action: 'pause' | 'resume' | 'stop') => {
    if (!engagementId || controlBusy) return
    setControlBusy(action)
    try {
      await controlEngagement(engagementId, action)
      const label = action === 'stop' ? 'Stop requested' : action === 'pause' ? 'Pause requested' : 'Resumed'
      toast.info(label, {
        description: action === 'stop'
          ? 'Loop will stop after the current step completes.'
          : action === 'pause'
            ? 'Loop will park itself after the current step.'
            : 'Loop is running again.',
      })
    } catch (err) {
      const msg = err instanceof Error ? err.message : `failed to ${action}`
      toast.error(`Could not ${action} engagement`, { description: msg })
    } finally {
      setControlBusy(null)
    }
  }

  const onStartDemo = async () => {
    setDemoLoading(true)
    try {
      clearEvents()
      const id = await startDemoEngagement()
      setEngagementId(id)
      toast.info('Demo engagement spawned', { description: 'Scripted replay — no Docker, no LLM.' })
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'failed to start demo'
      toast.error('Could not start demo', { description: msg })
    } finally {
      setDemoLoading(false)
    }
  }

  const statusQ = useQuery({
    queryKey: ['engagement-status', engagementId],
    queryFn: () => apiGet<EngagementStatus>(`/api/engagements/${engagementId}/status`),
    enabled: !!engagementId,
    refetchInterval: (q) => {
      const s = q.state.data?.state
      return s === 'done' || s === 'failed' ? false : 2000
    },
  })

  const stats = useMemo(() => deriveStats(events), [events])

  // Surface noteworthy events as toasts (one-shot per event id).
  //
  // KEY: use the monotonic e._id (NOT the array index — clearEvents()
  // resets the array but the Set kept indices {0,1,2,…}, swallowing
  // toasts for the second engagement of a session).
  //
  // On first mount AND on engagement change, we snapshot the current
  // events buffer as "already seen" so we never replay toasts for events
  // that arrived while the user was on another route. Without this,
  // navigating /run → /vault → /run remounts RunPage with an empty Set,
  // and the useEffect fires a fresh toast for every notable event still
  // sitting in the Zustand buffer (which holds up to 2000). Result was
  // a wall of toasts on every route switch — the user complaint.
  const toastedRef = useRef<Set<number> | null>(null)
  const lastEngagementRef = useRef<string | null | undefined>(undefined)
  useEffect(() => {
    if (toastedRef.current === null || lastEngagementRef.current !== engagementId) {
      toastedRef.current = new Set(events.map((e) => e._id))
      lastEngagementRef.current = engagementId
      return
    }
    const seen = toastedRef.current
    events.forEach((e) => {
      if (seen.has(e._id)) return
      seen.add(e._id)
      const t = String(e.type)
      if (t === 'engagement.ready') toast.success('Engagement ready', { description: 'Vault initialized, agent armed.' })
      if (t === 'engagement.done')  toast.success('Engagement complete')
      if (t === 'engagement.failed')toast.error('Engagement failed',  { description: typeof e.error === 'string' ? e.error : undefined })
      if (t === 'chain.hypothesis') toast.info('New chain hypothesis', { description: typeof e.name === 'string' ? e.name : undefined, duration: 6000 })
      if (t === 'race.phase')       toast.info(`Race phase → ${String(e.phase)}`, { duration: 3500 })
    })
  }, [events, engagementId])

  // IMPORTANT: every hook MUST run on every render — declare them above
  // any early return. Adding hooks after a conditional return changes the
  // hook count between renders (engagementId null -> set) and React kills
  // the whole subtree, leaving the page completely black.
  const elapsed = useElapsedSeconds(statusQ.data)
  const lastEvent = events.length > 0 ? events[events.length - 1] : null
  const findings = useMemo(() => collectFindings(events), [events])

  if (!engagementId) {
    return (
      <EmptyState
        icon={<Activity className="h-10 w-10" />}
        title="No engagement spawned yet"
        description="Start one from the Config page — or try a 30-second scripted demo to see what /run + /vault look like."
        action={
          <div className="flex flex-wrap items-center justify-center gap-2">
            <Link to="/config">
              <Button leftIcon={<Target className="h-4 w-4" />}>Configure</Button>
            </Link>
            <Button
              variant="ghost"
              onClick={onStartDemo}
              disabled={demoLoading}
              leftIcon={
                demoLoading
                  ? <Loader2 className="h-4 w-4 animate-spin" />
                  : <PlayCircle className="h-4 w-4" />
              }
            >
              Try a demo run
            </Button>
          </div>
        }
      />
    )
  }

  return (
    <div className="flex h-full flex-col gap-4">
      {/* Header */}
      <header className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-4xl font-bold tracking-[-0.03em]">Live run</h1>
          <div className="mt-0.5 flex items-center gap-2 text-xs text-[var(--color-muted)]">
            <span className="font-mono text-[var(--color-fg)]">{engagementId.slice(0, 24)}</span>
            {statusQ.data?.vault_dir && (
              <Link
                to={`/vault?engagement=${encodeURIComponent(engagementNameFromVaultDir(statusQ.data.vault_dir))}`}
                className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[var(--color-muted)] transition-colors hover:bg-[var(--color-border)] hover:text-[var(--color-fg)]"
              >
                <Folder className="h-3 w-3" />
                open in vault
                <ChevronRight className="h-3 w-3" />
              </Link>
            )}
          </div>
        </div>
        <div className="flex items-center gap-2">
          <ConnectionPill status={wsStatus} />
          {(() => {
            const { paused, stopped } = derivePauseState(events)
            const state = statusQ.data?.state
            if (state === 'running' && paused) {
              return <Pill tone="warning" dot>paused · {fmtElapsed(elapsed)}</Pill>
            }
            if (state === 'running' && stopped) {
              return <Pill tone="neutral" dot>stopping…</Pill>
            }
            if (state === 'running') {
              return <Pill tone="success" dot pulse>running · {fmtElapsed(elapsed)}</Pill>
            }
            return null
          })()}
          {/* Control buttons — only meaningful while the engagement is
              live (state=ready/running). The action stays cooperative;
              actual effect may take ~30s. */}
          {engagementId && (statusQ.data?.state === 'running' || statusQ.data?.state === 'ready') && (() => {
            const { paused, stopped } = derivePauseState(events)
            return (
              <>
                {paused ? (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onControl('resume')}
                    disabled={controlBusy !== null || stopped}
                    leftIcon={<PlayCircle className="h-3.5 w-3.5" />}
                  >
                    resume
                  </Button>
                ) : (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => onControl('pause')}
                    disabled={controlBusy !== null || stopped}
                    leftIcon={<Pause className="h-3.5 w-3.5" />}
                  >
                    pause
                  </Button>
                )}
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => onControl('stop')}
                  disabled={controlBusy !== null || stopped}
                  leftIcon={<Square className="h-3.5 w-3.5" />}
                >
                  stop
                </Button>
              </>
            )
          })()}
          <Button variant="ghost" size="sm" onClick={clearEvents} leftIcon={<Eraser className="h-3.5 w-3.5" />}>
            clear
          </Button>
        </div>
      </header>

      {/* Failure banner */}
      {statusQ.data?.state === 'failed' && statusQ.data.error && (
        <motion.div
          initial={{ opacity: 0, y: -4 }}
          animate={{ opacity: 1, y: 0 }}
          className="flex items-start gap-2 rounded-lg border border-red-500/60 bg-red-500/10 p-3 text-sm text-red-700 dark:border-red-700/60 dark:bg-red-950/40 dark:text-red-200"
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <div className="text-xs font-bold uppercase">{statusQ.data.error_type ?? 'error'}</div>
            <div className="mt-1 font-mono text-xs">{statusQ.data.error}</div>
          </div>
        </motion.div>
      )}

      {/* Sandbox image pull — only while the first-run download is in flight */}
      <PullProgressBanner events={events} />

      {/* Hero stats */}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
        <StatCard icon={<Cog className="h-3.5 w-3.5" />} label="Step" value={stats.step} max={stats.maxSteps} />
        <StatCard icon={<Wrench className="h-3.5 w-3.5" />} label="Tools called" value={stats.toolCalls} />
        <StatCard icon={<ShieldAlert className="h-3.5 w-3.5" />} label="Findings" value={stats.findings} />
        <StatCard icon={<CircleDollarSign className="h-3.5 w-3.5" />} label="Spent" value={`$${stats.budgetSpent.toFixed(3)}`} highlight={stats.budgetSpent > 0} />
      </div>

      {/* Budget bar */}
      {stats.budgetTotal > 0 && (
        <Card className="!p-3">
          <div className="mb-1.5 flex items-center justify-between text-[11px] text-[var(--color-muted)]">
            <span className="flex items-center gap-1.5"><Gauge className="h-3 w-3" />budget</span>
            <span className="font-mono">${stats.budgetSpent.toFixed(3)} / ${stats.budgetTotal.toFixed(2)}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-[var(--color-border)]">
            <motion.div
              initial={{ width: 0 }}
              animate={{ width: `${Math.min(100, (stats.budgetSpent / stats.budgetTotal) * 100)}%` }}
              transition={{ duration: 0.5, ease: 'easeOut' }}
              className={cn(
                'h-full rounded-full',
                stats.budgetSpent / stats.budgetTotal > 0.85
                  ? 'bg-red-500'
                  : stats.budgetSpent / stats.budgetTotal > 0.6
                    ? 'bg-amber-500'
                    : 'bg-[var(--color-accent)]',
              )}
            />
          </div>
        </Card>
      )}

      {/* Two-column: feed + side panels.
          grid-rows-1 (1fr track) is critical — without it the grid tracks
          stretch to their content, the timeline panel grows past the
          viewport instead of internally scrolling, and the last events
          end up clipped underneath /main without a way to scroll to them. */}
      <div className="grid min-h-0 flex-1 grid-cols-1 grid-rows-1 gap-4 lg:grid-cols-3">
        <div className="lg:col-span-2 flex min-h-0 flex-col">
          <CardTitle icon={<Activity className="h-3.5 w-3.5" />}>Event timeline</CardTitle>
          <EventTimeline events={events} />
        </div>
        <div className="flex min-h-0 flex-col gap-3 overflow-hidden">
          <NowDoingPanel lastEvent={lastEvent} state={statusQ.data?.state ?? null} />
          <FindingsPanel findings={findings} />
        </div>
      </div>
    </div>
  )
}

// ----- Stats panel -----

function StatCard({ icon, label, value, max, highlight }: {
  icon: React.ReactNode; label: string; value: string | number; max?: number; highlight?: boolean
}) {
  return (
    <div className={cn(highlight ? 'surface-live p-5' : 'surface p-5')}>
      <div className="flex items-center gap-1.5 text-[10px] font-medium uppercase tracking-[0.10em] text-[var(--color-muted)]">
        <span className="text-[var(--color-muted)]">{icon}</span>
        {label}
      </div>
      <div className="mt-3 flex items-baseline gap-1.5">
        {/* Raycast-style hero numbers: massive, tight tracking, tabular
            so digit width doesn't jitter when the value increments. */}
        <motion.span
          key={String(value)}
          initial={{ opacity: 0.4 }}
          animate={{ opacity: 1 }}
          transition={{ duration: 0.18 }}
          className="font-mono text-[44px] font-semibold leading-none tracking-[-0.03em] text-[var(--color-fg)]"
        >
          {value}
        </motion.span>
        {typeof max === 'number' && max > 0 && (
          <span className="font-mono text-[13px] text-[var(--color-muted)]">/ {max}</span>
        )}
      </div>
    </div>
  )
}

// ----- Sandbox image pull progress -----

/** The first engagement on a fresh machine pulls the ~2.2 GB Kali image.
 * The pull is "active" once a sandbox.image_pull event arrives and until a
 * lifecycle/step event supersedes it. docker reports per-layer, so we show
 * an indeterminate bar + the live status line rather than a misleading %. */
function derivePullProgress(
  events: EventRecord[],
): { status: string; layer: string | null } | null {
  let lastIdx = -1
  for (let i = events.length - 1; i >= 0; i--) {
    if (events[i].type === 'sandbox.image_pull') {
      lastIdx = i
      break
    }
  }
  if (lastIdx === -1) return null
  for (let i = lastIdx + 1; i < events.length; i++) {
    const t = events[i].type
    if (
      t === 'engagement.ready' ||
      t === 'step.start' ||
      t === 'engagement.done' ||
      t === 'engagement.failed'
    ) {
      return null
    }
  }
  const ev = events[lastIdx]
  return { status: ev.status || 'Pulling…', layer: ev.layer ?? null }
}

function PullProgressBanner({ events }: { events: EventRecord[] }) {
  const pull = useMemo(() => derivePullProgress(events), [events])
  if (!pull) return null
  return (
    <Card className="!p-3">
      <div className="mb-1.5 flex items-center justify-between text-[11px] text-[var(--color-muted)]">
        <span className="flex items-center gap-1.5">
          <Download className="h-3 w-3 text-[var(--color-accent)]" />
          pulling sandbox image · {pull.status}
          {pull.layer && <span className="font-mono opacity-70">{pull.layer.slice(0, 12)}</span>}
        </span>
        <span className="text-[var(--color-muted)]">first run only</span>
      </div>
      <div className="h-1.5 overflow-hidden rounded-full bg-[var(--color-border)]">
        <div className="board-live-dot h-full w-1/3 rounded-full bg-[var(--color-accent)]" />
      </div>
    </Card>
  )
}

// ----- Connection pill -----

function ConnectionPill({ status }: { status: WsStatus }) {
  const tone: PillTone =
    status === 'open' ? 'success'
  : status === 'connecting' ? 'warning'
  : 'danger'
  return (
    <Pill tone={tone} dot pulse={status !== 'open'}>
      ws · {status}
    </Pill>
  )
}

// ----- "Now doing" side panel -----

function NowDoingPanel({ lastEvent, state }: { lastEvent: EventRecord | null; state: EngagementStatus['state'] | null }) {
  if (!lastEvent) {
    return (
      <Card>
        <CardTitle icon={<Brain className="h-3.5 w-3.5" />}>Now doing</CardTitle>
        <div className="flex items-center gap-2 text-xs text-[var(--color-muted)]">
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
          waiting for first event…
        </div>
      </Card>
    )
  }
  const t = String(lastEvent.type)
  const title =
    t === 'tool.call'   ? `Calling ${lastEvent.name ?? 'tool'}`
  : t === 'tool.result' ? `Result from ${lastEvent.name ?? 'tool'}`
  : t === 'llm.start'   ? 'Thinking…'
  : t === 'llm.end'     ? 'Idle'
  : t === 'step.start'  ? `Starting step ${lastEvent.step}`
  : t === 'sandbox.image_pull' ? 'Pulling sandbox image…'
  : t === 'chain.hypothesis' ? `Chain emerged: ${lastEvent.name ?? ''}`
  : t === 'race.phase'  ? `Race phase: ${lastEvent.phase}`
  : t

  const detail = lastEvent.preview ? String(lastEvent.preview) : lastEvent.args ? JSON.stringify(lastEvent.args).slice(0, 140) : ''

  return (
    <Card accent={state === 'running'}>
      <CardTitle icon={<Brain className="h-3.5 w-3.5" />}>Now doing</CardTitle>
      <div className="text-sm font-semibold text-[var(--color-fg)]">{title}</div>
      {detail && (
        <div className="mt-1 max-h-24 overflow-hidden font-mono text-[11px] text-[var(--color-muted)]">
          {detail}
        </div>
      )}
    </Card>
  )
}

// ----- Findings side panel -----

function FindingsPanel({ findings }: { findings: FindingHint[] }) {
  return (
    <Card className="flex min-h-0 flex-1 flex-col overflow-hidden">
      <CardTitle icon={<Sparkles className="h-3.5 w-3.5" />}>Recent findings & chains</CardTitle>
      {findings.length === 0 ? (
        <div className="flex flex-1 items-center justify-center px-4 text-center text-xs text-[var(--color-muted)]">
          none yet — they appear here as the agent writes them.
        </div>
      ) : (
        <ul className="space-y-1.5 overflow-auto">
          <AnimatePresence>
            {findings.map((f, i) => (
              <motion.li
                key={`${f.kind}-${i}-${f.label}`}
                initial={{ opacity: 0, x: -8 }}
                animate={{ opacity: 1, x: 0 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.18 }}
                className="flex items-start gap-2 rounded border border-[var(--color-border)] bg-[var(--color-bg)] p-2"
              >
                <span className={cn(
                  'mt-0.5 rounded p-1',
                  f.kind === 'chain' ? 'bg-[var(--color-accent)]/15 text-[var(--color-accent)]' : 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
                )}>
                  {f.kind === 'chain' ? <Link2 className="h-3 w-3" /> : <ShieldAlert className="h-3 w-3" />}
                </span>
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--color-muted)]">
                    {f.kind}{typeof f.step === 'number' && ` · step ${f.step}`}
                  </div>
                  <div className="truncate text-xs text-[var(--color-fg)]">{f.label}</div>
                </div>
              </motion.li>
            ))}
          </AnimatePresence>
        </ul>
      )}
    </Card>
  )
}

// ----- Event timeline -----


function EventTimeline({ events }: { events: EventRecord[] }) {
  const [filter, setFilter] = useState<EventFilter>('all')
  const filtered = useMemo(() => filterEvents(events, filter), [events, filter])
  const feedRef = useRef<HTMLDivElement>(null)
  const prevLenRef = useRef(0)
  const focusedItem = useUiStore((s) => s.focusedItem)
  const setFocusedItem = useUiStore((s) => s.setFocusedItem)
  const openInspector = useUiStore((s) => s.openInspector)
  const focusedId =
    focusedItem?.kind === 'event' ? focusedItem.data._id : null

  useEffect(() => {
    // When a burst arrives (demo replay: 5+ events in one frame), a
    // smooth scroll never catches the bottom because each new event
    // re-targets the still-in-flight animation — looks like a stuck UI.
    // Use 'auto' for bursts, 'smooth' for the steady single-event drip.
    const delta = events.length - prevLenRef.current
    prevLenRef.current = events.length
    if (delta <= 0) return
    feedRef.current?.scrollTo({
      top: feedRef.current.scrollHeight,
      behavior: delta > 3 ? 'auto' : 'smooth',
    })
  }, [events.length])

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="mb-2 flex flex-wrap items-center gap-1">
        {EVENT_FILTERS.map((f) => (
          <button
            key={f}
            type="button"
            onClick={() => setFilter(f)}
            className={cn(
              'rounded-full px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-wider transition-colors',
              filter === f
                ? 'bg-[var(--color-accent)] text-[var(--color-on-accent)]'
                : 'bg-[var(--color-panel)] text-[var(--color-muted)] hover:text-[var(--color-fg)]',
            )}
          >
            {f}
          </button>
        ))}
        <span className="ml-auto text-[10px] text-[var(--color-muted)]">
          {filtered.length} / {events.length}
        </span>
      </div>

      <div
        ref={feedRef}
        className="flex-1 overflow-auto rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)] p-3"
      >
        {events.length === 0 ? (
          <div className="flex h-full items-center justify-center gap-2 text-xs text-[var(--color-muted)]">
            <Loader2 className="h-3.5 w-3.5 animate-spin" /> waiting for events…
          </div>
        ) : filtered.length === 0 ? (
          <div className="flex h-full items-center justify-center text-xs text-[var(--color-muted)]">
            no events match the <span className="mx-1 font-mono">{filter}</span> filter
          </div>
        ) : (
          <ul className="space-y-1">
            <AnimatePresence initial={false}>
              {filtered.map((e) => (
                <motion.li
                  // Use the store's monotonic _id, not the filtered array
                  // index. Switching the filter chip re-indexes the list,
                  // and index-based keys collide across filters →
                  // AnimatePresence skips enter/exit and the new entries
                  // appear without animation.
                  // No `layout` prop: in a 200-event timeline it forces
                  // a layout-pass per child on every append (O(n²) ish).
                  // Plain enter animation is enough — the list always
                  // appends at the bottom, so reordering anims aren't
                  // even visually useful here.
                  key={e._id}
                  initial={{ opacity: 0, y: -4 }}
                  animate={{ opacity: 1, y: 0 }}
                  transition={{ duration: 0.12 }}
                  onClick={() => {
                    setFocusedItem({ kind: 'event', data: e })
                    openInspector()
                  }}
                  className={cn(
                    'cv-row cursor-pointer rounded px-1 -mx-1 transition-colors',
                    focusedId === e._id
                      ? 'bg-[var(--color-accent)]/15 ring-1 ring-[var(--color-accent)]/40'
                      : 'hover:bg-[var(--color-panel-2)]',
                  )}
                >
                  <FeedEntry event={e} />
                </motion.li>
              ))}
            </AnimatePresence>
          </ul>
        )}
      </div>
    </div>
  )
}

// ----- Single event line -----

function FeedEntry({ event }: { event: EventRecord }) {
  const t = String(event.type)
  if (t === 'step.start') {
    const step = typeof event.step === 'number' ? event.step : '?'
    return (
      <div className="my-2 flex items-center gap-2 text-[10px] uppercase tracking-wider text-[var(--color-accent)]">
        <span>── step {step}</span>
        <span className="flex-1 border-t border-[var(--color-border)]" />
      </div>
    )
  }
  if (t === 'chain.hypothesis') {
    const name = String(event.name ?? '')
    const severity = event.severity
    return (
      <div className="my-1 flex items-start gap-2 rounded bg-[var(--color-accent)]/10 px-2 py-1.5">
        <Link2 className="mt-0.5 h-3 w-3 text-[var(--color-accent)]" />
        <div className="text-xs">
          <span className="font-semibold text-[var(--color-accent)]">chain emerged</span>
          <span className="ml-2 text-[var(--color-fg)]">{name}</span>
          {typeof severity === 'number' && (
            <span className="ml-2 font-mono text-[10px] text-[var(--color-muted)]">cvss {severity.toFixed(1)}</span>
          )}
        </div>
      </div>
    )
  }
  return <EventLine event={event} />
}

const EVENT_ICON: Record<string, React.ReactNode> = {
  'tool.call':   <Hammer className="h-3 w-3" />,
  'tool.result': <CheckCircle2 className="h-3 w-3" />,
  'llm.start':   <Brain className="h-3 w-3" />,
  'llm.end':     <Brain className="h-3 w-3" />,
  'budget.spent':<CircleDollarSign className="h-3 w-3" />,
  'engagement.starting': <Clock className="h-3 w-3" />,
  'engagement.ready':    <CheckCircle2 className="h-3 w-3" />,
  'engagement.done':     <CheckCircle2 className="h-3 w-3" />,
  'engagement.failed':   <AlertTriangle className="h-3 w-3" />,
  'race.phase':  <Zap className="h-3 w-3" />,
  'vault.note_written': <Folder className="h-3 w-3" />,
}

function EventLine({ event }: { event: EventRecord }) {
  const { type, ...rest } = event
  const t = String(type)
  const icon = EVENT_ICON[t] ?? <Search className="h-3 w-3" />
  const restKeys = Object.keys(rest).filter((k) => k !== 'step')
  const color = typeColor(t)
  return (
    <div className="flex items-start gap-2 font-mono text-[11px]">
      <span className={cn('mt-0.5 shrink-0', color)}>{icon}</span>
      <span className={cn('shrink-0', color)}>{t}</span>
      {restKeys.length > 0 && (
        <span className="flex-1 text-[var(--color-muted)]">
          {restKeys.map((k) => (
            <span key={k} className="mr-2">
              {k}=<span className="text-[var(--color-fg)]">{formatValue(rest[k])}</span>
            </span>
          ))}
        </span>
      )}
    </div>
  )
}

// Per-event-type color: stays in the institutional B&W palette for
// every "operator-facing" event (engagement, chain, llm, default).
// Color is reserved for *data* — failures stay red, budget warnings
// amber, and the engine-step markers keep a single, deliberate
// hue so they're scannable in a dense timeline.
//
// 600 on light / 300 on dark — both have enough contrast against
// their respective backgrounds without the wash-out of e.g. text-sky-200
// on white or text-sky-700 on near-black.
function typeColor(t: string): string {
  if (t.startsWith('engagement.failed') || t.startsWith('error')) return 'text-red-600 dark:text-red-400'
  if (t.startsWith('engagement.'))   return 'text-[var(--color-accent)]'
  if (t.startsWith('tool.'))         return 'text-[var(--color-fg)]'
  // Engine-step events: a single deliberate B&W signal — bolder weight
  // + uppercase mono, color kept institutional so the timeline reads
  // as monochrome data, not a rainbow.
  if (t.startsWith('step.'))         return 'font-semibold text-[var(--color-fg)]'
  if (t.startsWith('budget.'))       return 'text-amber-600 dark:text-amber-400'
  if (t.startsWith('chain.'))        return 'text-[var(--color-accent)]'
  // Race-condition / branching events: same red as failures, but the
  // event type already differentiates it in the timeline header.
  if (t.startsWith('race.'))         return 'text-red-600 dark:text-red-400'
  if (t.startsWith('llm.'))          return 'text-[var(--color-muted)]'
  return 'text-[var(--color-fg)]'
}

function engagementNameFromVaultDir(vaultDir: string): string {
  const parts = vaultDir.replace(/\\/g, '/').split('/').filter(Boolean)
  return parts[parts.length - 2] ?? ''
}

function formatValue(v: unknown): string {
  if (v === null) return 'null'
  if (typeof v === 'string') return v.length > 80 ? `${v.slice(0, 80)}…` : v
  if (typeof v === 'number' || typeof v === 'boolean') return String(v)
  return JSON.stringify(v)
}

// ----- Elapsed-seconds hook -----

function useElapsedSeconds(status?: EngagementStatus): number {
  const [now, setNow] = useState(() => Date.now() / 1000)
  useEffect(() => {
    if (!status || status.state === 'done' || status.state === 'failed') return
    const id = setInterval(() => setNow(Date.now() / 1000), 1000)
    return () => clearInterval(id)
    // Only state matters here — depending on the whole `status` object
    // would restart the 1s ticker on every 2s status poll for no reason.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [status?.state])
  if (!status) return 0
  const end = status.finished_at ?? now
  return Math.max(0, end - status.started_at)
}

function fmtElapsed(seconds: number): string {
  if (seconds < 60) return `${Math.floor(seconds)}s`
  const m = Math.floor(seconds / 60)
  const s = Math.floor(seconds % 60)
  return `${m}m${s.toString().padStart(2, '0')}s`
}
