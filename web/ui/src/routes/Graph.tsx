/**
 * Graph — the offensive attack-surface graph (G2 + visual rework).
 *
 * A structured, hierarchically laid-out view (dagre, see lib/graphLayout)
 * of the graph the backend derives from the vault + the authored overlay:
 * hosts, services, findings, creds as typed nodes; offensive edges between
 * them; hypotheses and attack-paths the agent/operator authored.
 *
 * Design: enterprise-clean. Structural nodes stay neutral; SEVERITY is the
 * only colour signal (a critical finding glows red); violet is reserved for
 * selection + authored (overlay) elements. Hovering or selecting a node
 * enters "focus mode" — everything not on its path dims, so an attack chain
 * reads at a glance. Authored attack-paths animate a left→right flow.
 *
 * Interactions: drag empty canvas → pan · wheel → zoom toward cursor · drag
 * a node → reposition (session-local) · hover → focus its neighbourhood ·
 * click → select + open its vault file in the Inspector · minimap → jump.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ComponentType } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  KeyRound, Lightbulb, Link2, Maximize2, MousePointer2, Network, Server, Share2,
  ShieldAlert, Trash2,
} from 'lucide-react'

import { apiGet, apiPost } from '@/lib/api'
import {
  type GraphData, type GraphEdge, type GraphKind, type PositionedNode,
  graphBounds, layoutGraph,
} from '@/lib/graphLayout'
import { cn } from '@/lib/cn'
import { useUiStore } from '@/lib/store'
import { EmptyState } from '@/components/ui/EmptyState'

type Engagement = { name: string; modified_at: number }
type Viewport = { x: number; y: number; scale: number }
type Tool = 'select' | 'connect' | 'hypothesis'

const SCALE_MIN = 0.2
const SCALE_MAX = 2.5

// ---------- page shell (engagement resolution mirrors Board) ----------

export default function GraphPage() {
  const [searchParams, setSearchParams] = useSearchParams()
  const queryEngagement = searchParams.get('engagement')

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

  if (engagementsQ.isSuccess && engagementsQ.data.engagements.length === 0) {
    return (
      <EmptyState
        icon={<Share2 className="h-10 w-10" />}
        title="No engagement yet"
        description="Spawn one from Config — its attack surface will graph itself here as the agent discovers hosts, services and findings."
      />
    )
  }
  if (!engagement) {
    return <div className="text-sm text-[var(--color-muted)]">Loading…</div>
  }

  return (
    <GraphCanvas
      key={engagement}
      engagement={engagement}
      engagements={engagementsQ.data?.engagements ?? []}
      onSwitchEngagement={(name) => {
        const next = new URLSearchParams(searchParams)
        if (name) next.set('engagement', name)
        else next.delete('engagement')
        setSearchParams(next)
      }}
    />
  )
}

// ---------- canvas ----------

function GraphCanvas({
  engagement, engagements, onSwitchEngagement,
}: {
  engagement: string
  engagements: Engagement[]
  onSwitchEngagement: (name: string) => void
}) {
  const setFocusedItem = useUiStore((s) => s.setFocusedItem)
  const storeEngagementId = useUiStore((s) => s.engagementId)
  const isLive = engagement === storeEngagementId

  const queryClient = useQueryClient()
  const graphQ = useQuery({
    queryKey: ['attack-graph', engagement],
    queryFn: () => apiGet<GraphData>(`/api/graph/engagements/${engagement}`),
    refetchInterval: isLive ? 4000 : false,
  })

  // Operator authoring — every action POSTs to the overlay and the endpoint
  // returns the refolded graph, so we drop it straight into the cache (no
  // refetch round-trip). The agent picks it up at its next graph_summary.
  const opMut = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiPost<GraphData>(`/api/graph/engagements/${engagement}/op`, body),
    onSuccess: (data) => queryClient.setQueryData(['attack-graph', engagement], data),
  })

  const layout = useMemo<PositionedNode[]>(
    () => (graphQ.data ? layoutGraph(graphQ.data) : []),
    [graphQ.data],
  )
  const edges = useMemo<GraphEdge[]>(() => graphQ.data?.edges ?? [], [graphQ.data])
  const stats = graphQ.data?.stats

  // Adjacency for focus mode — undirected neighbourhood of every node.
  const neighbours = useMemo(() => {
    const m = new Map<string, Set<string>>()
    for (const e of edges) {
      ;(m.get(e.from) ?? m.set(e.from, new Set()).get(e.from)!).add(e.to)
      ;(m.get(e.to) ?? m.set(e.to, new Set()).get(e.to)!).add(e.from)
    }
    return m
  }, [edges])

  // Session-local position overrides (drag). Not persisted: the graph is a
  // live read, so a refetch shouldn't fight stored coordinates.
  const [overrides, setOverrides] = useState<Map<string, { x: number; y: number }>>(new Map())
  const nodes = useMemo<PositionedNode[]>(() => {
    if (overrides.size === 0) return layout
    return layout.map((n) => {
      const o = overrides.get(n.id)
      return o ? { ...n, x: o.x, y: o.y } : n
    })
  }, [layout, overrides])

  const [viewport, setViewport] = useState<Viewport>({ x: 0, y: 0, scale: 1 })
  const [selected, setSelected] = useState<string | null>(null)
  const [hovered, setHovered] = useState<string | null>(null)
  const [canvasSize, setCanvasSize] = useState<{ w: number; h: number }>({ w: 0, h: 0 })
  // Editing toolbar state.
  const [tool, setTool] = useState<Tool>('select')
  const [connectSource, setConnectSource] = useState<string | null>(null)
  const [composerOpen, setComposerOpen] = useState(false)
  const canvasRef = useRef<HTMLDivElement>(null)

  const selectedNode = useMemo(
    () => (selected ? layout.find((n) => n.id === selected) ?? null : null),
    [selected, layout],
  )
  const canDelete = !!selectedNode?.overlay

  // Track the canvas size so the minimap can project the viewport rectangle
  // without reading the ref during render (forbidden by react-hooks/refs).
  useEffect(() => {
    const el = canvasRef.current
    if (!el) return
    const ro = new ResizeObserver((entries) => {
      const r = entries[0]?.contentRect
      if (r) setCanvasSize({ w: r.width, h: r.height })
    })
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  // The node whose neighbourhood is in focus (hover wins over selection).
  const focusId = hovered ?? selected
  const litIds = useMemo(() => {
    if (!focusId) return null
    const set = new Set<string>([focusId])
    for (const n of neighbours.get(focusId) ?? []) set.add(n)
    return set
  }, [focusId, neighbours])

  // ---------- pan ----------
  const panRef = useRef<{ sx: number; sy: number; vx: number; vy: number } | null>(null)
  const [isPanning, setIsPanning] = useState(false)
  const onCanvasPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0 || e.target !== canvasRef.current) return
    panRef.current = { sx: e.clientX, sy: e.clientY, vx: viewport.x, vy: viewport.y }
    setIsPanning(true)
    canvasRef.current?.setPointerCapture(e.pointerId)
    setSelected(null)
    setFocusedItem(null)
    setConnectSource(null)
  }
  const onCanvasPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const p = panRef.current
    if (!p) return
    setViewport((v) => ({ ...v, x: p.vx + (e.clientX - p.sx), y: p.vy + (e.clientY - p.sy) }))
  }
  const onCanvasPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    panRef.current = null
    setIsPanning(false)
    if (canvasRef.current?.hasPointerCapture(e.pointerId)) {
      canvasRef.current.releasePointerCapture(e.pointerId)
    }
  }

  const onWheel = (e: React.WheelEvent<HTMLDivElement>) => {
    e.preventDefault()
    const rect = canvasRef.current?.getBoundingClientRect()
    if (!rect) return
    const delta = -e.deltaY * 0.0015
    setViewport((v) => {
      const newScale = clamp(v.scale + delta * v.scale, SCALE_MIN, SCALE_MAX)
      const ratio = newScale / v.scale
      const cx = e.clientX - rect.left
      const cy = e.clientY - rect.top
      return { scale: newScale, x: cx - (cx - v.x) * ratio, y: cy - (cy - v.y) * ratio }
    })
  }

  // ---------- node drag ----------
  const dragRef = useRef<
    { id: string; sx: number; sy: number; nx: number; ny: number; moved: boolean } | null
  >(null)
  const [liveDrag, setLiveDrag] = useState<{ id: string; x: number; y: number } | null>(null)
  const onNodePointerDown = (e: React.PointerEvent<HTMLDivElement>, n: PositionedNode) => {
    if (e.button !== 0) return
    e.stopPropagation()
    ;(e.currentTarget as HTMLDivElement).setPointerCapture(e.pointerId)
    dragRef.current = { id: n.id, sx: e.clientX, sy: e.clientY, nx: n.x, ny: n.y, moved: false }
  }
  const onNodePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const d = dragRef.current
    if (!d) return
    const dx = (e.clientX - d.sx) / viewport.scale
    const dy = (e.clientY - d.sy) / viewport.scale
    if (Math.abs(dx) + Math.abs(dy) > 2) {
      d.moved = true
      setLiveDrag({ id: d.id, x: d.nx + dx, y: d.ny + dy })
    }
  }
  const onNodePointerUp = (e: React.PointerEvent<HTMLDivElement>, n: PositionedNode) => {
    const d = dragRef.current
    dragRef.current = null
    if ((e.currentTarget as HTMLDivElement).hasPointerCapture(e.pointerId)) {
      (e.currentTarget as HTMLDivElement).releasePointerCapture(e.pointerId)
    }
    if (d?.moved && liveDrag) {
      const { x, y, id } = liveDrag
      setOverrides((prev) => new Map(prev).set(id, { x, y }))
      setLiveDrag(null)
      return
    }
    setLiveDrag(null)
    // Connect tool — pick a source node, then a target → draw an attack path.
    if (tool === 'connect') {
      if (!connectSource) {
        setConnectSource(n.id)
      } else if (connectSource !== n.id) {
        opMut.mutate({ op: 'add_path', from: connectSource, to: n.id })
        setConnectSource(null)
        setTool('select')
      } else {
        setConnectSource(null)
      }
      return
    }
    // Click (not drag) → select + open the source markdown in the Inspector.
    setSelected(n.id)
    if (n.rel) setFocusedItem({ kind: 'vault-file', data: { engagement, rel: n.rel } })
  }

  const deleteSelected = useCallback(() => {
    if (!selected) return
    const node = layout.find((n) => n.id === selected)
    if (!node?.overlay) return // only authored nodes are removable
    opMut.mutate({ op: 'remove_node', target: selected })
    setSelected(null)
    setFocusedItem(null)
  }, [selected, layout, opMut, setFocusedItem])

  // Keyboard: Esc cancels a tool / selection, Delete removes an authored node.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === 'INPUT' || tag === 'TEXTAREA') return
      if (e.key === 'Escape') {
        setConnectSource(null)
        setComposerOpen(false)
        setTool('select')
        setSelected(null)
        return
      }
      if (e.key === 'v' || e.key === 'V') setTool('select')
      else if (e.key === 'c' || e.key === 'C') setTool('connect')
      else if (e.key === 'n' || e.key === 'N') { setTool('hypothesis'); setComposerOpen(true) }
      else if (e.key === 'Delete' || e.key === 'Backspace') deleteSelected()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [deleteSelected])

  const effectiveNodes = useMemo(() => {
    if (!liveDrag) return nodes
    return nodes.map((n) => (n.id === liveDrag.id ? { ...n, x: liveDrag.x, y: liveDrag.y } : n))
  }, [nodes, liveDrag])
  const effectiveById = useMemo(
    () => new Map(effectiveNodes.map((n) => [n.id, n])),
    [effectiveNodes],
  )

  const centerView = useCallback(() => {
    const rect = canvasRef.current?.getBoundingClientRect()
    const b = graphBounds(layout)
    if (!rect || b.w === 0) {
      setViewport({ x: 0, y: 0, scale: 1 })
      return
    }
    // Inset the fit so the floating legend (left) and the minimap / fit
    // button never cover the graph.
    const padL = 208
    const padR = 24
    const padY = 24
    const availW = Math.max(rect.width - padL - padR, 80)
    const availH = Math.max(rect.height - padY * 2, 80)
    const scale = clamp(Math.min(availW / b.w, availH / b.h, 1), SCALE_MIN, 1)
    setViewport({
      x: padL + (availW - b.w * scale) / 2 - b.minX * scale,
      y: padY + (availH - b.h * scale) / 2 - b.minY * scale,
      scale,
    })
  }, [layout])

  // Fit the whole surface into view once the first layout lands, and again
  // after the operator adds a node (which may land off-screen in a new
  // column) so the just-authored node is always visible.
  const didFit = useRef(false)
  const refitNext = useRef(false)
  useEffect(() => {
    if (layout.length === 0) return
    if (!didFit.current || refitNext.current) {
      didFit.current = true
      refitNext.current = false
      centerView()
    }
  }, [layout, centerView])

  const jumpTo = useCallback((wx: number, wy: number) => {
    const rect = canvasRef.current?.getBoundingClientRect()
    if (!rect) return
    setViewport((v) => ({ ...v, x: rect.width / 2 - wx * v.scale, y: rect.height / 2 - wy * v.scale }))
  }, [])

  // ---------- render ----------

  return (
    <div className="flex h-full flex-col gap-3">
      <header className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-4xl font-bold tracking-[-0.03em]">Graph</h1>
          <div className="mt-0.5 text-xs text-[var(--color-muted)]">
            offensive attack surface — hover a node to trace its path · click to inspect
          </div>
        </div>
        <select
          value={engagement}
          onChange={(e) => onSwitchEngagement(e.target.value)}
          className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-1.5 text-sm"
        >
          {[...engagements]
            .sort((a, b) => b.modified_at - a.modified_at)
            .map((e) => (
              <option key={e.name} value={e.name}>{e.name}</option>
            ))}
        </select>
      </header>

      <div
        ref={canvasRef}
        onPointerDown={onCanvasPointerDown}
        onPointerMove={onCanvasPointerMove}
        onPointerUp={onCanvasPointerUp}
        onPointerCancel={onCanvasPointerUp}
        onWheel={onWheel}
        className="graph-grid relative min-h-0 flex-1 overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-bg)]"
        style={{
          cursor: isPanning
            ? 'grabbing'
            : tool === 'connect'
            ? 'crosshair'
            : 'default',
        }}
      >
        <Toolbar
          tool={tool}
          connecting={connectSource != null}
          canDelete={canDelete}
          onTool={(t) => {
            setTool(t)
            setConnectSource(null)
            if (t === 'hypothesis') setComposerOpen(true)
          }}
          onDelete={deleteSelected}
          onFit={centerView}
        />
        <Legend />

        {composerOpen && (
          <HypothesisComposer
            attachTo={selectedNode && selectedNode.kind !== 'hypothesis' ? selectedNode.id : null}
            pending={opMut.isPending}
            onSubmit={(label, note, attachTo) => {
              refitNext.current = true // reveal the new node even if it lands off-screen
              opMut.mutate({ op: 'add_hypothesis', label, note, attach_to: attachTo })
              setComposerOpen(false)
              setTool('select')
            }}
            onCancel={() => { setComposerOpen(false); setTool('select') }}
          />
        )}

        {connectSource && (
          <div className="pointer-events-none absolute left-1/2 top-3 z-10 -translate-x-1/2 rounded-md border border-[var(--color-accent)]/50 bg-[var(--color-panel)] px-3 py-1 text-[11px] text-[var(--color-accent)] shadow-[var(--shadow-card)]">
            click a target node to draw the attack path · Esc to cancel
          </div>
        )}

        <div
          className="absolute left-0 top-0 origin-top-left"
          style={{
            transform: `translate(${viewport.x}px, ${viewport.y}px) scale(${viewport.scale})`,
            pointerEvents: 'none',
          }}
        >
          <EdgesLayer edges={edges} byId={effectiveById} litIds={litIds} focusId={focusId} />
          {effectiveNodes.map((n) => (
            <GraphNodeView
              key={n.id}
              node={n}
              selected={selected === n.id || connectSource === n.id}
              dimmed={litIds != null && !litIds.has(n.id)}
              onPointerDown={(e) => onNodePointerDown(e, n)}
              onPointerMove={onNodePointerMove}
              onPointerUp={(e) => onNodePointerUp(e, n)}
              onPointerEnter={() => setHovered(n.id)}
              onPointerLeave={() => setHovered((h) => (h === n.id ? null : h))}
            />
          ))}
        </div>

        {isLive && (
          <div className="pointer-events-none absolute bottom-3 left-3 flex items-center gap-1.5 rounded-md border border-[var(--color-success)]/40 bg-[var(--color-panel)] px-2 py-1 text-[10px] uppercase tracking-wider text-[var(--color-success)]">
            <span className="board-live-dot h-1.5 w-1.5 rounded-full bg-[var(--color-success)]" />
            live
          </div>
        )}

        {nodes.length > 0 && (
          <Minimap nodes={nodes} viewport={viewport} canvasSize={canvasSize} onJump={jumpTo} />
        )}

        {stats && (
          <div className="pointer-events-none absolute bottom-3 right-[188px] rounded-md border border-[var(--color-border)] bg-[var(--color-panel)] px-2 py-1 font-mono text-[10px] tabular-nums text-[var(--color-muted)]">
            {Math.round(viewport.scale * 100)}% · {stats.nodes}n · {stats.edges}e
            {stats.max_cvss != null && ` · max ${stats.max_cvss.toFixed(1)}`}
          </div>
        )}

        {graphQ.isSuccess && nodes.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 text-center text-xs text-[var(--color-muted)]">
            <ShieldAlert className="h-8 w-8 opacity-50" />
            No attack surface yet — the graph fills in as the agent discovers hosts and services.
          </div>
        )}
      </div>
    </div>
  )
}

function clamp(n: number, min: number, max: number): number {
  if (n < min) return min
  if (n > max) return max
  return n
}

// ---------- kind + severity visual language ----------

const KIND_ICON: Record<GraphKind, ComponentType<{ className?: string; style?: React.CSSProperties }>> = {
  host: Server,
  service: Network,
  finding: ShieldAlert,
  cred: KeyRound,
  hypothesis: Lightbulb,
}
const KIND_LABEL: Record<GraphKind, string> = {
  host: 'Host', service: 'Service', finding: 'Finding', cred: 'Cred', hypothesis: 'Hypo',
}

function severityColor(cvss: number | null | undefined): string {
  if (cvss == null) return 'var(--color-muted)'
  if (cvss >= 9.0) return 'var(--color-danger)'
  if (cvss >= 7.0) return 'var(--color-warning)'
  if (cvss >= 4.0) return 'var(--color-accent)'
  return 'var(--color-muted)'
}

// Structural edges stay neutral (the surface is scaffolding); authored
// edges are violet; severity never colours edges (it lives on the nodes).
const EDGE_STYLE: Record<GraphEdge['kind'], { stroke: string; dash?: string; flow?: boolean; label: string }> = {
  runs:    { stroke: 'var(--color-border-strong)', label: 'runs' },
  affects: { stroke: 'var(--color-muted)', label: 'affects' },
  chain:   { stroke: 'var(--color-muted)', dash: '4 4', label: 'chain' },
  on:      { stroke: 'var(--color-border-strong)', dash: '2 4', label: 'on' },
  path:    { stroke: 'var(--color-accent)', flow: true, label: 'path' },
  relates: { stroke: 'var(--color-accent)', dash: '2 4', label: 'relates' },
}

// ---------- editing toolbar ----------

type ToolDef = { key: Tool; icon: ComponentType<{ className?: string }>; label: string; hint: string }
const TOOLS: readonly ToolDef[] = [
  { key: 'select',     icon: MousePointer2, label: 'Select',          hint: 'V' },
  { key: 'connect',    icon: Link2,         label: 'Draw attack path', hint: 'C' },
  { key: 'hypothesis', icon: Lightbulb,     label: 'Add hypothesis',   hint: 'N' },
]

function Toolbar({
  tool, connecting, canDelete, onTool, onDelete, onFit,
}: {
  tool: Tool
  connecting: boolean
  canDelete: boolean
  onTool: (t: Tool) => void
  onDelete: () => void
  onFit: () => void
}) {
  return (
    <div
      onPointerDown={(e) => e.stopPropagation()}
      className="absolute left-3 top-3 z-10 flex flex-col gap-0.5 rounded-md border border-[var(--color-border)] bg-[var(--color-panel)]/95 p-1 shadow-[var(--shadow-card)] backdrop-blur"
    >
      {TOOLS.map((t) => (
        <ToolButton
          key={t.key}
          icon={t.icon}
          label={`${t.label} (${t.hint})`}
          active={tool === t.key}
          dot={t.key === 'connect' && connecting}
          onClick={() => onTool(t.key)}
        />
      ))}
      <div className="my-1 h-px w-full bg-[var(--color-border)]" />
      <ToolButton icon={Trash2} label="Delete authored node (Del)" disabled={!canDelete} onClick={onDelete} />
      <ToolButton icon={Maximize2} label="Fit to view" onClick={onFit} />
    </div>
  )
}

function ToolButton({
  icon: Icon, label, active, dot, disabled, onClick,
}: {
  icon: ComponentType<{ className?: string }>
  label: string
  active?: boolean
  dot?: boolean
  disabled?: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      title={label}
      aria-label={label}
      aria-pressed={!!active}
      className={cn(
        'relative flex h-8 w-8 items-center justify-center rounded transition-colors',
        disabled
          ? 'cursor-not-allowed text-[var(--color-border-strong)]'
          : active
          ? 'bg-[var(--color-panel-2)] text-[var(--color-accent)]'
          : 'text-[var(--color-muted)] hover:bg-[var(--color-panel-2)] hover:text-[var(--color-fg)]',
      )}
    >
      <Icon className="h-3.5 w-3.5" />
      {dot && <span aria-hidden className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]" />}
    </button>
  )
}

// ---------- hypothesis composer ----------

function HypothesisComposer({
  attachTo, pending, onSubmit, onCancel,
}: {
  attachTo: string | null
  pending: boolean
  onSubmit: (label: string, note: string | undefined, attachTo: string | undefined) => void
  onCancel: () => void
}) {
  const [label, setLabel] = useState('')
  const [note, setNote] = useState('')
  const [attach, setAttach] = useState(attachTo != null)
  const inputRef = useRef<HTMLInputElement>(null)
  useEffect(() => { inputRef.current?.focus() }, [])

  const submit = () => {
    const l = label.trim()
    if (!l) return
    onSubmit(l, note.trim() || undefined, attach && attachTo ? attachTo : undefined)
  }

  return (
    <div
      onPointerDown={(e) => e.stopPropagation()}
      className="absolute left-1/2 top-3 z-20 w-[340px] -translate-x-1/2 rounded-lg border border-[var(--color-accent)]/40 bg-[var(--color-panel)] p-3 shadow-[var(--shadow-hero)]"
    >
      <div className="mb-2 flex items-center gap-1.5 text-[11px] font-medium text-[var(--color-fg)]">
        <Lightbulb className="h-3.5 w-3.5 text-[var(--color-accent)]" />
        New hypothesis
      </div>
      <input
        ref={inputRef}
        value={label}
        onChange={(e) => setLabel(e.target.value)}
        onKeyDown={(e) => {
          if (e.key === 'Enter') submit()
          else if (e.key === 'Escape') onCancel()
        }}
        placeholder="e.g. SSRF → cloud metadata creds"
        className="mb-2 w-full rounded border border-[var(--color-border)] bg-[var(--color-bg)] px-2 py-1.5 text-[12px] outline-none focus:border-[var(--color-accent)]"
      />
      <input
        value={note}
        onChange={(e) => setNote(e.target.value)}
        onKeyDown={(e) => { if (e.key === 'Enter') submit(); else if (e.key === 'Escape') onCancel() }}
        placeholder="note / rationale (optional)"
        className="mb-2 w-full rounded border border-[var(--color-border)] bg-[var(--color-bg)] px-2 py-1.5 text-[11px] text-[var(--color-muted)] outline-none focus:border-[var(--color-accent)]"
      />
      {attachTo && (
        <label className="mb-2 flex cursor-pointer items-center gap-1.5 text-[11px] text-[var(--color-muted)]">
          <input type="checkbox" checked={attach} onChange={(e) => setAttach(e.target.checked)} />
          stem from <span className="font-mono text-[var(--color-fg)]">{attachTo}</span>
        </label>
      )}
      <div className="flex justify-end gap-2">
        <button
          type="button"
          onClick={onCancel}
          className="rounded px-2.5 py-1 text-[11px] text-[var(--color-muted)] hover:text-[var(--color-fg)]"
        >
          Cancel
        </button>
        <button
          type="button"
          onClick={submit}
          disabled={pending || !label.trim()}
          className="rounded bg-[var(--color-accent)] px-2.5 py-1 text-[11px] font-medium text-[var(--color-on-accent,#fff)] disabled:opacity-50"
        >
          Add
        </button>
      </div>
    </div>
  )
}

// ---------- legend ----------

function Legend() {
  return (
    <div
      onPointerDown={(e) => e.stopPropagation()}
      className="absolute right-3 top-3 z-10 flex flex-col gap-2 rounded-lg border border-[var(--color-border)] bg-[var(--color-panel)]/95 px-3 py-2.5 text-[10px] shadow-[var(--shadow-card)] backdrop-blur"
    >
      <div className="flex flex-col gap-1.5">
        {(Object.keys(KIND_LABEL) as GraphKind[]).map((k) => {
          const Icon = KIND_ICON[k]
          return (
            <span key={k} className="flex items-center gap-1.5 text-[var(--color-muted)]">
              <Icon className="h-3 w-3" />
              {KIND_LABEL[k]}
            </span>
          )
        })}
      </div>
      <div className="flex flex-col gap-1 border-t border-[var(--color-border)] pt-2">
        {(Object.keys(EDGE_STYLE) as GraphEdge['kind'][]).map((k) => (
          <span key={k} className="flex items-center gap-1.5 text-[var(--color-muted)]">
            <svg width={18} height={6} className="shrink-0">
              <line
                x1={0} y1={3} x2={18} y2={3}
                stroke={EDGE_STYLE[k].stroke}
                strokeWidth={1.5}
                strokeDasharray={EDGE_STYLE[k].dash}
              />
            </svg>
            {EDGE_STYLE[k].label}
          </span>
        ))}
      </div>
    </div>
  )
}

// ---------- edges ----------

function EdgesLayer({
  edges, byId, litIds, focusId,
}: {
  edges: GraphEdge[]
  byId: Map<string, PositionedNode>
  litIds: Set<string> | null
  focusId: string | null
}) {
  return (
    <svg
      width={12000}
      height={12000}
      style={{ position: 'absolute', left: 0, top: 0, overflow: 'visible', pointerEvents: 'none' }}
    >
      <defs>
        <marker id="ah-muted" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--color-muted)" />
        </marker>
        <marker id="ah-accent" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--color-accent)" />
        </marker>
      </defs>
      {edges.map((ed, i) => {
        const a = byId.get(ed.from)
        const b = byId.get(ed.to)
        if (!a || !b) return null
        const style = EDGE_STYLE[ed.kind]
        const aRight = a.x + a.w / 2 <= b.x + b.w / 2
        const ax = aRight ? a.x + a.w : a.x
        const bx = aRight ? b.x : b.x + b.w
        const ay = a.y + a.h / 2
        const by = b.y + b.h / 2
        const mx = (ax + bx) / 2
        const d = `M ${ax} ${ay} C ${mx} ${ay} ${mx} ${by} ${bx} ${by}`
        const incident = focusId === ed.from || focusId === ed.to
        const dim = litIds != null && !incident
        const accent = style.stroke.includes('accent')
        return (
          <path
            key={`${ed.from}->${ed.to}:${ed.kind}:${i}`}
            d={d}
            className={cn(style.flow && !dim && 'graph-flow')}
            stroke={style.stroke}
            strokeWidth={incident ? 2 : 1.25}
            strokeOpacity={dim ? 0.12 : 0.85}
            strokeDasharray={style.flow ? undefined : style.dash}
            markerEnd={accent ? 'url(#ah-accent)' : 'url(#ah-muted)'}
            fill="none"
          />
        )
      })}
    </svg>
  )
}

// ---------- node ----------

function GraphNodeView({
  node, selected, dimmed,
  onPointerDown, onPointerMove, onPointerUp, onPointerEnter, onPointerLeave,
}: {
  node: PositionedNode
  selected: boolean
  dimmed: boolean
  onPointerDown: (e: React.PointerEvent<HTMLDivElement>) => void
  onPointerMove: (e: React.PointerEvent<HTMLDivElement>) => void
  onPointerUp: (e: React.PointerEvent<HTMLDivElement>) => void
  onPointerEnter: () => void
  onPointerLeave: () => void
}) {
  const Icon = KIND_ICON[node.kind]
  const isFinding = node.kind === 'finding'
  const isHypo = node.kind === 'hypothesis'
  const sev = isFinding ? severityColor(node.cvss) : null
  // Critical findings earn a faint glow so the eye lands on them first.
  const critical = isFinding && typeof node.cvss === 'number' && node.cvss >= 9.0
  return (
    <div
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      onPointerEnter={onPointerEnter}
      onPointerLeave={onPointerLeave}
      style={{
        position: 'absolute',
        transform: `translate(${node.x}px, ${node.y}px)`,
        width: node.w, height: node.h,
        pointerEvents: 'auto',
        opacity: dimmed ? 0.22 : 1,
        boxShadow: selected
          ? 'var(--shadow-accent)'
          : critical
          ? '0 0 0 1px color-mix(in srgb, var(--color-danger) 30%, transparent), 0 6px 20px -10px color-mix(in srgb, var(--color-danger) 45%, transparent)'
          : 'var(--shadow-card)',
        transition: 'opacity 0.16s ease, box-shadow 0.16s ease',
      }}
      className={cn(
        'graph-node-in group flex cursor-grab flex-col overflow-hidden rounded-lg border bg-[var(--color-panel)] active:cursor-grabbing',
        isHypo && 'border-dashed',
        selected
          ? 'border-[var(--color-accent)]'
          : isHypo
          ? 'border-[var(--color-accent)]/55'
          : 'border-[var(--color-border)] hover:border-[var(--color-border-strong)]',
      )}
    >
      {/* Findings carry a left severity rail — the only colour on the card. */}
      {isFinding && (
        <span aria-hidden className="pointer-events-none absolute inset-y-0 left-0 w-[3px]" style={{ background: sev! }} />
      )}
      <div className="flex h-full flex-col justify-center gap-1 px-3 py-2">
        <div className="flex items-center gap-1.5">
          <Icon
            className="h-3.5 w-3.5 shrink-0"
            // Icon stays neutral except on findings (severity) / hypos (accent).
            style={{ color: isFinding ? sev! : isHypo ? 'var(--color-accent)' : 'var(--color-muted)' }}
          />
          <span className="shrink-0 font-mono text-[8px] uppercase tracking-[0.08em] text-[var(--color-muted)]">
            {KIND_LABEL[node.kind]}
          </span>
          <span className="min-w-0 flex-1 truncate text-[12.5px] font-semibold text-[var(--color-fg)]" title={node.label}>
            {node.label}
          </span>
          {isFinding && typeof node.cvss === 'number' && (
            <span className="shrink-0 font-mono text-[11px] font-semibold tabular-nums" style={{ color: sev! }} title={`CVSS ${node.cvss.toFixed(1)}`}>
              {node.cvss.toFixed(1)}
            </span>
          )}
          {node.kind === 'host' && node.alive && (
            <span title="alive" className="h-1.5 w-1.5 shrink-0 rounded-full bg-[var(--color-success)]" />
          )}
        </div>
        <div className="flex items-center gap-1.5 truncate text-[10.5px] text-[var(--color-muted)]" title={subtitleOf(node)}>
          {isFinding && node.status && <StatusDot status={node.status} />}
          <span className="truncate">{subtitleOf(node)}</span>
        </div>
      </div>
    </div>
  )
}

function StatusDot({ status }: { status: string }) {
  const color =
    status === 'confirmed'       ? 'var(--color-success)'
  : status === 'candidate'       ? 'var(--color-warning)'
  : status === 'false_positive'  ? 'var(--color-danger)'
  :                                'var(--color-muted)'
  return <span title={status} className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: color }} />
}

function subtitleOf(n: PositionedNode): string {
  switch (n.kind) {
    case 'host':
      return [n.ip, (n.tech_stack ?? []).slice(0, 3).join(' · ')].filter(Boolean).join('  ·  ') || 'host'
    case 'service':
      return n.banner || n.protocol || 'service'
    case 'finding':
      return n.title || (n.status ?? 'finding')
    case 'cred':
      return [n.host, n.source].filter(Boolean).join('  ·  ') || 'credential'
    case 'hypothesis':
      return [n.note, n.author && `· ${n.author}`].filter(Boolean).join('  ') || 'hypothesis'
    default:
      return ''
  }
}

// ---------- minimap ----------

const MINI_W = 168
const MINI_H = 108
const MINI_PAD = 8

function Minimap({
  nodes, viewport, canvasSize, onJump,
}: {
  nodes: PositionedNode[]
  viewport: Viewport
  canvasSize: { w: number; h: number }
  onJump: (wx: number, wy: number) => void
}) {
  const b = useMemo(() => graphBounds(nodes), [nodes])
  if (b.w === 0) return null

  const scale = Math.min((MINI_W - MINI_PAD * 2) / b.w, (MINI_H - MINI_PAD * 2) / b.h)
  const toMini = (wx: number, wy: number) => ({
    x: MINI_PAD + (wx - b.minX) * scale,
    y: MINI_PAD + (wy - b.minY) * scale,
  })
  const fromMini = (mx: number, my: number) => ({
    wx: (mx - MINI_PAD) / scale + b.minX,
    wy: (my - MINI_PAD) / scale + b.minY,
  })

  // Visible world rectangle = the canvas viewport projected back to world.
  let viewRect: { x: number; y: number; w: number; h: number } | null = null
  if (canvasSize.w > 0) {
    const p0 = toMini(-viewport.x / viewport.scale, -viewport.y / viewport.scale)
    viewRect = {
      x: p0.x, y: p0.y,
      w: (canvasSize.w / viewport.scale) * scale,
      h: (canvasSize.h / viewport.scale) * scale,
    }
  }

  const onClick = (e: React.MouseEvent<SVGSVGElement>) => {
    const box = (e.currentTarget as SVGSVGElement).getBoundingClientRect()
    const { wx, wy } = fromMini(e.clientX - box.left, e.clientY - box.top)
    onJump(wx, wy)
  }

  return (
    <div
      onPointerDown={(e) => e.stopPropagation()}
      className="absolute bottom-3 right-3 z-10 overflow-hidden rounded-md border border-[var(--color-border)] bg-[var(--color-panel)]/95 shadow-[var(--shadow-card)] backdrop-blur"
      style={{ width: MINI_W, height: MINI_H }}
    >
      <svg width={MINI_W} height={MINI_H} onClick={onClick} style={{ cursor: 'pointer', display: 'block' }}>
        {nodes.map((n) => {
          const c = toMini(n.x + n.w / 2, n.y + n.h / 2)
          const fill =
            n.kind === 'finding' ? severityColor(n.cvss)
          : n.kind === 'hypothesis' ? 'var(--color-accent)'
          : 'var(--color-muted)'
          return <circle key={n.id} cx={c.x} cy={c.y} r={1.9} fill={fill} fillOpacity={0.9} />
        })}
        {viewRect && (
          <rect
            x={viewRect.x} y={viewRect.y} width={viewRect.w} height={viewRect.h}
            fill="color-mix(in srgb, var(--color-accent) 12%, transparent)"
            stroke="var(--color-accent)" strokeWidth={1}
            rx={2}
          />
        )}
      </svg>
    </div>
  )
}
