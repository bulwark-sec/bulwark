/**
 * Board — quiet, Figma-style whiteboard.
 *
 * Design rules (in order of priority):
 *   1. Calm visual. Hairline borders, no icon colour, no uppercase
 *      tracking-wide labels, no inset rings.
 *   2. Discoverability via hover. No tool palette. Card handles
 *      reveal themselves when the cursor is on the card.
 *   3. State mutations never touch localStorage during a drag.
 *      Live position lives in a ref + a single piece of "ghost"
 *      state for the active node; the board commits + persists on
 *      pointerup only. Same for resize, pan, edge-draw.
 *
 * Interactions:
 *   - Drag empty canvas → pan
 *   - Wheel → zoom toward the cursor
 *   - Double-click empty canvas → new editable note at that point
 *   - Drag a card → move it
 *   - Double-click a card body → inline edit (esc cancel, blur saves)
 *   - Hover a card → drag the right-edge handle onto another card
 *     to draw an edge (Figma style)
 *   - Click a card / edge → select
 *   - Backspace or Delete → remove selection (cascading edges too)
 *   - Esc → clear selection / cancel an in-progress connect
 *   - Bottom-right pill: zoom level + Center + Reset layout buttons
 *
 * Per-engagement state in localStorage as `hellhound.board.<engagement>`.
 * Backend persistence (.board.json in the vault) is a follow-up.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { ComponentType } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import {
  Crosshair, Download, Eraser, Hand, LayoutGrid, Link2, MousePointer2,
  PenSquare, StickyNote,
} from 'lucide-react'

import { apiGet } from '@/lib/api'
import {
  type BoardEdge, type BoardNode, type BoardState,
  NODE_H_FINDING, NODE_H_MANUAL, NODE_W_DEFAULT,
  loadBoard, persistBoard,
} from '@/lib/boardStore'
import { cn } from '@/lib/cn'
import { useUiStore } from '@/lib/store'
import { EmptyState } from '@/components/ui/EmptyState'

type Engagement = { name: string; modified_at: number }
type TreeEntry = { rel: string; size: number; modified_at: number }
type FindingSummary = {
  rel: string
  id: string
  title: string
  cvss: number | null
  status: string | null
  is_chain: boolean
  parent_findings: string[]
}

type Viewport = { x: number; y: number; scale: number }
type Tool = 'select' | 'pan' | 'connect' | 'note'

const NODE_W_MIN = 160
const NODE_H_MIN = 64
const NODE_W_MAX = 520
const NODE_H_MAX = 360
const SCALE_MIN = 0.3
const SCALE_MAX = 2.5


// ---------- auto-import findings ----------

function gridPosition(index: number): { x: number; y: number } {
  const cols = 4
  return {
    x: 60 + (index % cols) * (NODE_W_DEFAULT + 36),
    y: 60 + Math.floor(index / cols) * (NODE_H_FINDING + 32),
  }
}

function mergeImports(existing: BoardNode[], findings: TreeEntry[]): BoardNode[] {
  const seen = new Set(existing.map((n) => n.id))
  const out: BoardNode[] = [...existing]
  let added = 0
  for (const f of findings) {
    const id = `finding:${f.rel}`
    if (seen.has(id)) continue
    out.push({
      id, kind: 'finding',
      label: f.rel.split('/').pop() ?? f.rel,
      body: '', rel: f.rel,
      w: NODE_W_DEFAULT, h: NODE_H_FINDING,
      ...gridPosition(existing.length + added++),
    })
  }
  return out
}

// ---------- page ----------

export default function BoardPage() {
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
        icon={<PenSquare className="h-10 w-10" />}
        title="No engagement yet"
        description="Spawn one from Config — its findings will appear here as cards on the whiteboard."
      />
    )
  }
  if (!engagement) {
    return <div className="text-sm text-[var(--color-muted)]">Loading…</div>
  }

  return (
    <BoardCanvas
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

function BoardCanvas({
  engagement, engagements, onSwitchEngagement,
}: {
  engagement: string
  engagements: Engagement[]
  onSwitchEngagement: (name: string) => void
}) {
  const setFocusedItem = useUiStore((s) => s.setFocusedItem)

  // Live mode kicks in when the board engagement IS the one currently
  // running. We refetch the tree + summary every 4s so new findings
  // pop in without manual refresh.
  const storeEngagementId = useUiStore((s) => s.engagementId)
  const isLive = engagement === storeEngagementId

  const treeQ = useQuery({
    queryKey: ['tree', engagement],
    queryFn: () =>
      apiGet<{ entries: TreeEntry[] }>(`/api/vault/engagements/${engagement}/tree`),
    refetchInterval: isLive ? 4000 : false,
  })

  const summaryQ = useQuery({
    queryKey: ['findings-summary', engagement],
    queryFn: () =>
      apiGet<{ findings: FindingSummary[] }>(
        `/api/vault/engagements/${engagement}/findings-summary`,
      ),
    refetchInterval: isLive ? 4000 : false,
  })

  const findings = useMemo<TreeEntry[]>(
    () =>
      (treeQ.data?.entries ?? []).filter(
        (e) => e.rel.startsWith('findings/') && e.rel.endsWith('.md'),
      ),
    [treeQ.data],
  )

  // Index summaries by rel for O(1) lookup at render time, and by id
  // (e.g. "F-001") so chain edges can map parent IDs to nodes.
  const summaryByRel = useMemo(() => {
    const m = new Map<string, FindingSummary>()
    for (const f of summaryQ.data?.findings ?? []) m.set(f.rel, f)
    return m
  }, [summaryQ.data])

  const summaryById = useMemo(() => {
    const m = new Map<string, FindingSummary>()
    for (const f of summaryQ.data?.findings ?? []) m.set(f.id, f)
    return m
  }, [summaryQ.data])

  // Auto edges derived from chain findings. Each chain finding lists
  // its parent IDs; we materialise N-1 edges (parent[i] → parent[i+1])
  // so the operator sees the implied ordering immediately. Kept
  // separate from board.edges (no persistence) so reload doesn't
  // duplicate them.
  const autoEdges = useMemo<BoardEdge[]>(() => {
    const out: BoardEdge[] = []
    for (const f of summaryQ.data?.findings ?? []) {
      if (!f.is_chain || f.parent_findings.length < 2) continue
      for (let i = 0; i < f.parent_findings.length - 1; i++) {
        const a = summaryById.get(f.parent_findings[i])
        const b = summaryById.get(f.parent_findings[i + 1])
        if (!a || !b) continue
        out.push({
          id: `auto:${f.id}:${i}`,
          from: `finding:${a.rel}`,
          to: `finding:${b.rel}`,
        })
      }
    }
    return out
  }, [summaryQ.data, summaryById])

  const [board, setBoard] = useState<BoardState>(() => loadBoard(engagement))
  const [viewport, setViewport] = useState<Viewport>({ x: 0, y: 0, scale: 1 })

  // "Live" state used only during an in-flight gesture — committing to
  // the board fires React Query / storage writes, which we'd rather not
  // do 60 times a second. On pointerup we commit a single time.
  const [liveDrag, setLiveDrag] = useState<{ id: string; x: number; y: number } | null>(null)
  const [liveResize, setLiveResize] = useState<{ id: string; w: number; h: number } | null>(null)
  const [liveLink, setLiveLink] = useState<{ from: string; x: number; y: number } | null>(null)

  const [selectedNode, setSelectedNode] = useState<string | null>(null)
  const [selectedEdge, setSelectedEdge] = useState<string | null>(null)
  const [editing, setEditing] = useState<string | null>(null)
  const [tool, setTool] = useState<Tool>('select')
  // Connect tool's "first click" — set when a node is picked as source.
  const [connectSource, setConnectSource] = useState<string | null>(null)
  // Node ids that just landed (live mode) — for the pulse animation.
  const [justAdded, setJustAdded] = useState<Set<string>>(new Set())
  const knownIdsRef = useRef<Set<string>>(new Set())

  const canvasRef = useRef<HTMLDivElement>(null)

  // Auto-import findings as soon as the tree query lands.
  useEffect(() => {
    if (findings.length === 0) return
    setBoard((prev) => {
      const merged = mergeImports(prev.nodes, findings)
      if (merged.length === prev.nodes.length) return prev
      const next = { ...prev, nodes: merged }
      persistBoard(engagement, next)
      return next
    })
  }, [engagement, findings])

  // Detect newly-arrived nodes vs the previous render and queue them
  // for a brief pulse animation. We compare to a ref instead of the
  // previous board.nodes so we don't double-count cards that come
  // from the persisted state on initial mount.
  useEffect(() => {
    const seen = knownIdsRef.current
    if (seen.size === 0) {
      // First render — seed the baseline without animating.
      for (const n of board.nodes) seen.add(n.id)
      return
    }
    const fresh: string[] = []
    for (const n of board.nodes) {
      if (!seen.has(n.id)) {
        seen.add(n.id)
        fresh.push(n.id)
      }
    }
    if (fresh.length === 0) return
    setJustAdded((prev) => {
      const next = new Set(prev)
      for (const id of fresh) next.add(id)
      return next
    })
    const handle = window.setTimeout(() => {
      setJustAdded((prev) => {
        const next = new Set(prev)
        for (const id of fresh) next.delete(id)
        return next
      })
    }, 2400)
    return () => window.clearTimeout(handle)
  }, [board.nodes])

  // When the engagement changes, reset the "known ids" baseline so
  // we don't animate every card on switch.
  useEffect(() => {
    knownIdsRef.current = new Set()
    setJustAdded(new Set())
  }, [engagement])

  const updateBoard = useCallback(
    (mut: (prev: BoardState) => BoardState) => {
      setBoard((prev) => {
        const next = mut(prev)
        persistBoard(engagement, next)
        return next
      })
    },
    [engagement],
  )

  // ---------- coordinate helpers ----------

  const screenToWorld = useCallback(
    (cx: number, cy: number) => {
      const rect = canvasRef.current?.getBoundingClientRect()
      if (!rect) return { x: 0, y: 0 }
      return {
        x: (cx - rect.left - viewport.x) / viewport.scale,
        y: (cy - rect.top - viewport.y) / viewport.scale,
      }
    },
    [viewport],
  )

  // ---------- pan ----------

  const panRef = useRef<{ sx: number; sy: number; vx: number; vy: number } | null>(null)
  // Mirror the pan-in-progress flag into state so the canvas cursor can
  // react to it during render — panRef itself is mutated without a
  // re-render (it carries the gesture math), so reading .current in the
  // style object wouldn't reliably flip the cursor.
  const [isPanning, setIsPanning] = useState(false)
  const onCanvasPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return
    if (e.target !== canvasRef.current) return
    // Note tool turns a single canvas click into "drop a note here".
    if (tool === 'note') {
      const w = screenToWorld(e.clientX, e.clientY)
      const id = `manual:${Date.now()}`
      updateBoard((prev) => ({
        ...prev,
        nodes: [
          ...prev.nodes,
          {
            id, kind: 'manual', label: 'Note', body: '',
            x: w.x - NODE_W_DEFAULT / 2, y: w.y - NODE_H_MANUAL / 2,
            w: NODE_W_DEFAULT, h: NODE_H_MANUAL,
          },
        ],
      }))
      setSelectedNode(id)
      setEditing(id)
      setTool('select')
      return
    }
    panRef.current = { sx: e.clientX, sy: e.clientY, vx: viewport.x, vy: viewport.y }
    setIsPanning(true)
    canvasRef.current?.setPointerCapture(e.pointerId)
    setSelectedNode(null)
    setSelectedEdge(null)
    if (tool === 'connect') setConnectSource(null)
  }
  const onCanvasPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (liveLink) {
      const w = screenToWorld(e.clientX, e.clientY)
      setLiveLink({ ...liveLink, x: w.x, y: w.y })
      return
    }
    const p = panRef.current
    if (!p) return
    setViewport((v) => ({ ...v, x: p.vx + (e.clientX - p.sx), y: p.vy + (e.clientY - p.sy) }))
  }
  const onCanvasPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    panRef.current = null
    setIsPanning(false)
    setLiveLink(null)
    if (canvasRef.current?.hasPointerCapture(e.pointerId)) {
      canvasRef.current.releasePointerCapture(e.pointerId)
    }
  }
  const onCanvasDoubleClick = (e: React.MouseEvent<HTMLDivElement>) => {
    if (e.target !== canvasRef.current) return
    const w = screenToWorld(e.clientX, e.clientY)
    const id = `manual:${Date.now()}`
    updateBoard((prev) => ({
      ...prev,
      nodes: [
        ...prev.nodes,
        {
          id, kind: 'manual', label: 'Note', body: '',
          x: w.x - NODE_W_DEFAULT / 2, y: w.y - NODE_H_MANUAL / 2,
          w: NODE_W_DEFAULT, h: NODE_H_MANUAL,
        },
      ],
    }))
    setSelectedNode(id)
    setEditing(id)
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
      return {
        scale: newScale,
        x: cx - (cx - v.x) * ratio,
        y: cy - (cy - v.y) * ratio,
      }
    })
  }

  // ---------- node drag ----------

  const dragRef = useRef<{ id: string; sx: number; sy: number; nx: number; ny: number; moved: boolean } | null>(null)
  const onNodePointerDown = (e: React.PointerEvent<HTMLDivElement>, n: BoardNode) => {
    if (e.button !== 0 || editing === n.id) return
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
  const onNodePointerUp = (e: React.PointerEvent<HTMLDivElement>, n: BoardNode) => {
    const d = dragRef.current
    dragRef.current = null
    if ((e.currentTarget as HTMLDivElement).hasPointerCapture(e.pointerId)) {
      (e.currentTarget as HTMLDivElement).releasePointerCapture(e.pointerId)
    }
    if (d?.moved) {
      const drag = liveDrag
      setLiveDrag(null)
      if (drag) {
        updateBoard((prev) => ({
          ...prev,
          nodes: prev.nodes.map((nn) => (nn.id === drag.id ? { ...nn, x: drag.x, y: drag.y } : nn)),
        }))
      }
      return
    }
    // Connect tool → pick source then target.
    if (tool === 'connect' || e.shiftKey) {
      if (!connectSource) {
        setConnectSource(n.id)
      } else if (connectSource !== n.id) {
        const id = `${connectSource}->${n.id}`
        updateBoard((prev) => {
          if (prev.edges.some((ed) => ed.id === id)) return prev
          return { ...prev, edges: [...prev.edges, { id, from: connectSource, to: n.id }] }
        })
        setConnectSource(null)
      } else {
        setConnectSource(null)
      }
      return
    }
    // Click (not drag) → select + push to inspector for findings.
    setSelectedNode(n.id)
    setSelectedEdge(null)
    if (n.kind === 'finding' && n.rel) {
      setFocusedItem({ kind: 'vault-file', data: { engagement, rel: n.rel } })
    }
  }

  // ---------- node resize ----------

  const resizeRef = useRef<{ id: string; sx: number; sy: number; w: number; h: number } | null>(null)
  const onResizePointerDown = (e: React.PointerEvent<HTMLDivElement>, n: BoardNode) => {
    if (e.button !== 0) return
    e.stopPropagation()
    ;(e.currentTarget as HTMLDivElement).setPointerCapture(e.pointerId)
    resizeRef.current = { id: n.id, sx: e.clientX, sy: e.clientY, w: n.w, h: n.h }
  }
  const onResizePointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    const r = resizeRef.current
    if (!r) return
    const dw = (e.clientX - r.sx) / viewport.scale
    const dh = (e.clientY - r.sy) / viewport.scale
    setLiveResize({
      id: r.id,
      w: clamp(r.w + dw, NODE_W_MIN, NODE_W_MAX),
      h: clamp(r.h + dh, NODE_H_MIN, NODE_H_MAX),
    })
  }
  const onResizePointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
    const r = resizeRef.current
    resizeRef.current = null
    if ((e.currentTarget as HTMLDivElement).hasPointerCapture(e.pointerId)) {
      (e.currentTarget as HTMLDivElement).releasePointerCapture(e.pointerId)
    }
    const live = liveResize
    setLiveResize(null)
    if (r && live) {
      updateBoard((prev) => ({
        ...prev,
        nodes: prev.nodes.map((nn) => (nn.id === r.id ? { ...nn, w: live.w, h: live.h } : nn)),
      }))
    }
  }

  // ---------- link drag (right-edge handle → another card) ----------

  const onLinkPointerDown = (e: React.PointerEvent<HTMLDivElement>, n: BoardNode) => {
    if (e.button !== 0) return
    e.stopPropagation()
    canvasRef.current?.setPointerCapture(e.pointerId)
    setLiveLink({ from: n.id, x: n.x + n.w + 1, y: n.y + n.h / 2 })
  }
  // When a link drag ends over another node, the node's pointerup runs
  // first (capture bubbling). We expose a flag so node pointerups know
  // to treat as a "drop link here" instead of a normal select.
  const tryDropLinkOn = (targetId: string): boolean => {
    if (!liveLink) return false
    const from = liveLink.from
    setLiveLink(null)
    if (from === targetId) return true
    const id = `${from}->${targetId}`
    updateBoard((prev) => {
      if (prev.edges.some((ed) => ed.id === id)) return prev
      return { ...prev, edges: [...prev.edges, { id, from, to: targetId }] }
    })
    return true
  }

  // ---------- editing ----------

  const commitEdit = (id: string, body: string) => {
    updateBoard((prev) => ({
      ...prev,
      nodes: prev.nodes.map((n) => (n.id === id ? { ...n, body } : n)),
    }))
    setEditing(null)
  }

  // ---------- keyboard ----------

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (editing) return
      if (e.key === 'Escape') {
        setSelectedNode(null)
        setSelectedEdge(null)
        setLiveLink(null)
        setConnectSource(null)
        setTool('select')
        return
      }
      // Keyboard tool shortcuts (Figma convention).
      if (e.key === 'v' || e.key === 'V') setTool('select')
      else if (e.key === 'h' || e.key === 'H') setTool('pan')
      else if (e.key === 'c' || e.key === 'C') setTool('connect')
      else if (e.key === 'n' || e.key === 'N') setTool('note')
      if (e.key === 'Delete' || e.key === 'Backspace') {
        if (selectedEdge) {
          updateBoard((prev) => ({ ...prev, edges: prev.edges.filter((ed) => ed.id !== selectedEdge) }))
          setSelectedEdge(null)
        } else if (selectedNode) {
          updateBoard((prev) => ({
            nodes: prev.nodes.filter((n) => n.id !== selectedNode),
            edges: prev.edges.filter((ed) => ed.from !== selectedNode && ed.to !== selectedNode),
          }))
          setSelectedNode(null)
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [selectedNode, selectedEdge, editing, updateBoard])

  // ---------- export ----------

  const exportMarkdown = () => {
    const md = buildMarkdownExport({
      engagement,
      nodes: board.nodes,
      edges: [...board.edges, ...autoEdges],
      summaryByRel,
    })
    const blob = new Blob([md], { type: 'text/markdown' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    const stamp = new Date().toISOString().slice(0, 10)
    a.download = `${engagement}-board-${stamp}.md`
    document.body.appendChild(a)
    a.click()
    document.body.removeChild(a)
    URL.revokeObjectURL(url)
  }

  // ---------- derived: edges layer needs current positions/sizes ----------

  const effectiveNodes = useMemo(() => {
    if (!liveDrag && !liveResize) return board.nodes
    return board.nodes.map((n) => {
      let next = n
      if (liveDrag && liveDrag.id === n.id) next = { ...next, x: liveDrag.x, y: liveDrag.y }
      if (liveResize && liveResize.id === n.id) next = { ...next, w: liveResize.w, h: liveResize.h }
      return next
    })
  }, [board.nodes, liveDrag, liveResize])

  // ---------- render ----------

  return (
    <div className="flex h-full flex-col gap-3">
      <header className="flex flex-wrap items-baseline justify-between gap-3">
        <div>
          <h1 className="text-4xl font-bold tracking-[-0.03em]">Board</h1>
          <div className="mt-0.5 text-xs text-[var(--color-muted)]">
            {tool === 'connect'
              ? 'connect: click source then target'
              : tool === 'note'
              ? 'click anywhere to drop a note'
              : tool === 'pan'
              ? 'drag to pan'
              : 'pick a tool or just drag — double-click empty space for a note'}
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
        onDoubleClick={onCanvasDoubleClick}
        onWheel={onWheel}
        className="relative min-h-0 flex-1 overflow-hidden rounded-xl border border-[var(--color-border)] bg-[var(--color-panel)]"
        style={{
          cursor:
            isPanning ? 'grabbing'
            : liveLink ? 'crosshair'
            : tool === 'pan' ? 'grab'
            : tool === 'note' || tool === 'connect' ? 'crosshair'
            : 'default',
        }}
      >
        <FloatingToolbar
          tool={tool}
          connectSource={connectSource}
          onTool={(t) => {
            setTool(t)
            if (t !== 'connect') setConnectSource(null)
          }}
          onCenter={() => setViewport({ x: 0, y: 0, scale: 1 })}
          onResetLayout={() =>
            updateBoard((prev) => ({
              ...prev,
              nodes: prev.nodes.map((n, i) => ({ ...n, ...gridPosition(i) })),
            }))
          }
          onClearEdges={() => updateBoard((prev) => ({ ...prev, edges: [] }))}
          onExport={exportMarkdown}
        />
        {/* World — GPU transform via CSS, nothing else mutates here. */}
        <div
          className="absolute left-0 top-0 origin-top-left"
          style={{
            transform: `translate(${viewport.x}px, ${viewport.y}px) scale(${viewport.scale})`,
            pointerEvents: 'none',
          }}
        >
          <EdgesLayer
            nodes={effectiveNodes}
            edges={board.edges}
            autoEdges={autoEdges}
            selectedEdge={selectedEdge}
            liveLink={liveLink}
            onSelectEdge={(id) => {
              setSelectedEdge(id)
              setSelectedNode(null)
            }}
            onDeleteEdge={(id) => {
              updateBoard((prev) => ({ ...prev, edges: prev.edges.filter((ed) => ed.id !== id) }))
              setSelectedEdge(null)
            }}
          />
          {board.nodes.map((n) => {
            const live = liveDrag?.id === n.id || liveResize?.id === n.id
            const cur = live
              ? {
                  ...n,
                  x: liveDrag?.id === n.id ? liveDrag.x : n.x,
                  y: liveDrag?.id === n.id ? liveDrag.y : n.y,
                  w: liveResize?.id === n.id ? liveResize.w : n.w,
                  h: liveResize?.id === n.id ? liveResize.h : n.h,
                }
              : n
            const meta = n.rel ? summaryByRel.get(n.rel) : undefined
            const pulse = justAdded.has(n.id)
            return (
              <NodeView
                key={n.id}
                node={cur}
                meta={meta}
                selected={selectedNode === n.id}
                editing={editing === n.id}
                pulse={pulse}
                onPointerDown={(e) => onNodePointerDown(e, n)}
                onPointerMove={onNodePointerMove}
                onPointerUp={(e) => {
                  // If we're finishing a link drag, that wins.
                  if (liveLink && liveLink.from !== n.id) {
                    tryDropLinkOn(n.id)
                    return
                  }
                  onNodePointerUp(e, n)
                }}
                onDoubleClick={() => setEditing(n.id)}
                onCommitEdit={(body) => commitEdit(n.id, body)}
                onCancelEdit={() => setEditing(null)}
                onLinkHandleDown={(e) => onLinkPointerDown(e, n)}
                onResizeDown={(e) => onResizePointerDown(e, n)}
                onResizeMove={onResizePointerMove}
                onResizeUp={onResizePointerUp}
              />
            )
          })}
        </div>

        {/* Live badge — visible whenever the board is bound to the
            currently-running engagement; refetches kick in too. */}
        {isLive && (
          <div className="pointer-events-none absolute right-3 top-3 flex items-center gap-1.5 rounded-md border border-[var(--color-success)]/40 bg-[var(--color-panel)] px-2 py-1 text-[10px] uppercase tracking-wider text-[var(--color-success)]">
            <span className="board-live-dot h-1.5 w-1.5 rounded-full bg-[var(--color-success)]" />
            live
          </div>
        )}

        {/* Tiny status pill — zoom + counts only. Action buttons live
            in the floating toolbar top-left. */}
        <div className="pointer-events-none absolute bottom-3 right-3 rounded-md border border-[var(--color-border)] bg-[var(--color-panel)] px-2 py-1 font-mono text-[10px] tabular-nums text-[var(--color-muted)]">
          {Math.round(viewport.scale * 100)}% · {board.nodes.length}n · {board.edges.length}e
        </div>

        {board.nodes.length === 0 && treeQ.isSuccess && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center text-center text-xs text-[var(--color-muted)]">
            Double-click anywhere to start.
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

// ---------- severity + status helpers ----------

type SeverityBand = { name: string; color: string }

function severityBand(cvss: number | null): SeverityBand | null {
  if (cvss == null) return null
  if (cvss >= 9.0) return { name: 'critical', color: 'var(--color-danger)' }
  if (cvss >= 7.0) return { name: 'high',     color: 'var(--color-warning)' }
  if (cvss >= 4.0) return { name: 'medium',   color: 'var(--color-accent)' }
  if (cvss >  0.0) return { name: 'low',      color: 'var(--color-muted)' }
  return null
}

function StatusDot({ status }: { status: string | null }) {
  if (!status) return null
  // Compact circle on the right edge of the title — colour-coded so
  // the operator triages by glance without reading the label.
  const { color, label } =
    status === 'confirmed'       ? { color: 'var(--color-success)', label: 'confirmed' }
  : status === 'candidate'       ? { color: 'var(--color-warning)', label: 'candidate' }
  : status === 'not_exploitable' ? { color: 'var(--color-muted)',   label: 'not exploitable' }
  : status === 'false_positive'  ? { color: 'var(--color-danger)',  label: 'false positive' }
  :                                { color: 'var(--color-muted)',   label: status }
  return (
    <span
      aria-label={label}
      title={label}
      className="h-2 w-2 shrink-0 rounded-full"
      style={{ background: color }}
    />
  )
}

// ---------- floating toolbar ----------

type ToolDef = {
  key: Tool
  label: string
  hint: string
  icon: ComponentType<{ className?: string }>
}

const TOOL_DEFS: readonly ToolDef[] = [
  { key: 'select',  label: 'Select',  hint: 'V', icon: MousePointer2 },
  { key: 'pan',     label: 'Pan',     hint: 'H', icon: Hand },
  { key: 'connect', label: 'Connect', hint: 'C', icon: Link2 },
  { key: 'note',    label: 'Note',    hint: 'N', icon: StickyNote },
]

function FloatingToolbar({
  tool, connectSource, onTool, onCenter, onResetLayout, onClearEdges, onExport,
}: {
  tool: Tool
  connectSource: string | null
  onTool: (t: Tool) => void
  onCenter: () => void
  onResetLayout: () => void
  onClearEdges: () => void
  onExport: () => void
}) {
  return (
    <div
      // Stop pointer events bubbling to the canvas so clicking the
      // toolbar doesn't trigger pan / note-creation.
      onPointerDown={(e) => e.stopPropagation()}
      onDoubleClick={(e) => e.stopPropagation()}
      className="absolute left-3 top-3 z-10 flex flex-col gap-0.5 rounded-md border border-[var(--color-border)] bg-[var(--color-panel)] p-1 shadow-[var(--shadow-card)]"
    >
      {TOOL_DEFS.map((t) => (
        <ToolButton
          key={t.key}
          icon={t.icon}
          label={`${t.label} (${t.hint})`}
          active={tool === t.key}
          dot={t.key === 'connect' && !!connectSource}
          onClick={() => onTool(t.key)}
        />
      ))}
      <div className="my-1 h-px w-full bg-[var(--color-border)]" />
      <ToolButton icon={Crosshair}  label="Center view"     onClick={onCenter} />
      <ToolButton icon={LayoutGrid} label="Reset layout"    onClick={onResetLayout} />
      <ToolButton icon={Eraser}     label="Clear edges"     onClick={onClearEdges} />
      <div className="my-1 h-px w-full bg-[var(--color-border)]" />
      <ToolButton icon={Download}   label="Export chain (Markdown)" onClick={onExport} />
    </div>
  )
}

function ToolButton({
  icon: Icon, label, active, dot, onClick,
}: {
  icon: ComponentType<{ className?: string }>
  label: string
  active?: boolean
  dot?: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      title={label}
      aria-label={label}
      aria-pressed={!!active}
      className={cn(
        'relative flex h-8 w-8 items-center justify-center rounded transition-colors',
        active
          ? 'bg-[var(--color-panel-2)] text-[var(--color-accent)]'
          : 'text-[var(--color-muted)] hover:bg-[var(--color-panel-2)] hover:text-[var(--color-fg)]',
      )}
    >
      <Icon className="h-3.5 w-3.5" />
      {dot && (
        <span
          aria-hidden
          className="absolute right-1 top-1 h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]"
        />
      )}
    </button>
  )
}

// ---------- node ----------

function NodeView({
  node, meta, selected, editing, pulse,
  onPointerDown, onPointerMove, onPointerUp,
  onDoubleClick, onCommitEdit, onCancelEdit,
  onLinkHandleDown,
  onResizeDown, onResizeMove, onResizeUp,
}: {
  node: BoardNode
  meta: FindingSummary | undefined
  selected: boolean
  editing: boolean
  pulse: boolean
  onPointerDown: (e: React.PointerEvent<HTMLDivElement>) => void
  onPointerMove: (e: React.PointerEvent<HTMLDivElement>) => void
  onPointerUp: (e: React.PointerEvent<HTMLDivElement>) => void
  onDoubleClick: () => void
  onCommitEdit: (body: string) => void
  onCancelEdit: () => void
  onLinkHandleDown: (e: React.PointerEvent<HTMLDivElement>) => void
  onResizeDown: (e: React.PointerEvent<HTMLDivElement>) => void
  onResizeMove: (e: React.PointerEvent<HTMLDivElement>) => void
  onResizeUp: (e: React.PointerEvent<HTMLDivElement>) => void
}) {
  const severity = severityBand(meta?.cvss ?? null)
  return (
    <div
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={onPointerUp}
      style={{
        position: 'absolute',
        // translate is GPU-accelerated; left/top would invalidate layout
        // on every drag pixel. Translation lives in node.x / node.y.
        transform: `translate(${node.x}px, ${node.y}px)`,
        width: node.w, height: node.h,
        pointerEvents: 'auto',
      }}
      className={cn(
        'group relative flex cursor-grab flex-col overflow-hidden rounded-lg border bg-[var(--color-panel)] active:cursor-grabbing',
        selected
          ? 'border-[var(--color-accent)]'
          : 'border-[var(--color-border)] hover:border-[var(--color-border-strong)]',
        pulse && 'board-node-pulse',
      )}
    >
      {/* Left-edge severity strip — colour follows CVSS band. */}
      {severity && (
        <span
          aria-hidden
          className="pointer-events-none absolute inset-y-0 left-0 w-[3px]"
          style={{ background: severity.color }}
        />
      )}
      <div className="flex shrink-0 items-center gap-2 border-b border-[var(--color-border)] px-3 py-1.5 text-[12px] font-medium text-[var(--color-fg)]">
        <div className="min-w-0 flex-1 truncate" title={node.label}>{node.label}</div>
        {meta?.is_chain && (
          <span
            title="Chain finding"
            className="shrink-0 rounded bg-[var(--color-accent)]/15 px-1.5 py-px font-mono text-[9px] uppercase tracking-wider text-[var(--color-accent)]"
          >
            chain
          </span>
        )}
        {typeof meta?.cvss === 'number' && (
          <span
            title={`CVSS ${meta.cvss.toFixed(1)}`}
            className="shrink-0 font-mono text-[10px] tabular-nums"
            style={{ color: severity?.color ?? 'var(--color-muted)' }}
          >
            {meta.cvss.toFixed(1)}
          </span>
        )}
        <StatusDot status={meta?.status ?? null} />
      </div>
      <div
        onDoubleClick={onDoubleClick}
        // Body shouldn't start a card drag — only the header and empty
        // background should. But to keep things simple, body still
        // accepts drags too; the textarea inside an editing card stops
        // propagation so editing isn't interrupted.
        className="min-h-0 flex-1 cursor-text overflow-hidden p-2.5 text-[12px] leading-relaxed text-[var(--color-fg)]"
      >
        {editing ? (
          <NodeBodyEditor
            initial={node.body}
            onCommit={onCommitEdit}
            onCancel={onCancelEdit}
          />
        ) : node.body ? (
          <div className="h-full overflow-auto whitespace-pre-wrap break-words">{node.body}</div>
        ) : (
          <div className="text-[11px] italic text-[var(--color-muted)]">
            {node.kind === 'manual' ? 'Double-click to write…' : 'Double-click to add notes…'}
          </div>
        )}
      </div>

      {/* Right-edge link handle — only visible on hover or selection. */}
      <div
        onPointerDown={onLinkHandleDown}
        title="Drag onto another card to link"
        className={cn(
          'absolute -right-1.5 top-1/2 h-3 w-3 -translate-y-1/2 rounded-full border bg-[var(--color-panel)] transition-opacity',
          selected
            ? 'border-[var(--color-accent)] opacity-100'
            : 'border-[var(--color-border-strong)] opacity-0 group-hover:opacity-100',
        )}
      />

      {/* Resize handle — subtle diagonal grip bottom-right. */}
      <div
        onPointerDown={onResizeDown}
        onPointerMove={onResizeMove}
        onPointerUp={onResizeUp}
        onPointerCancel={onResizeUp}
        title="Drag to resize"
        className="absolute bottom-0 right-0 h-3 w-3 cursor-se-resize opacity-0 group-hover:opacity-100"
      >
        <svg viewBox="0 0 12 12" className="h-full w-full text-[var(--color-border-strong)]">
          <line x1="3" y1="11" x2="11" y2="3" stroke="currentColor" strokeWidth="1.5" />
          <line x1="7" y1="11" x2="11" y2="7" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </div>
    </div>
  )
}

function NodeBodyEditor({
  initial, onCommit, onCancel,
}: {
  initial: string
  onCommit: (body: string) => void
  onCancel: () => void
}) {
  const [value, setValue] = useState(initial)
  const ref = useRef<HTMLTextAreaElement>(null)
  useEffect(() => {
    ref.current?.focus()
    ref.current?.select()
  }, [])
  return (
    <textarea
      ref={ref}
      value={value}
      onChange={(e) => setValue(e.target.value)}
      onBlur={() => onCommit(value)}
      onKeyDown={(e) => {
        if (e.key === 'Escape') {
          e.stopPropagation()
          onCancel()
        } else if (e.key === 'Enter' && (e.metaKey || e.ctrlKey)) {
          e.preventDefault()
          onCommit(value)
        }
      }}
      onPointerDown={(e) => e.stopPropagation()}
      placeholder="Notes, payloads, next steps…"
      className="block h-full w-full resize-none border-0 bg-transparent p-0 text-[12px] leading-relaxed text-[var(--color-fg)] outline-none"
    />
  )
}

// ---------- edges ----------

function EdgesLayer({
  nodes, edges, autoEdges, selectedEdge, liveLink, onSelectEdge, onDeleteEdge,
}: {
  nodes: BoardNode[]
  edges: BoardEdge[]
  autoEdges: BoardEdge[]
  selectedEdge: string | null
  liveLink: { from: string; x: number; y: number } | null
  onSelectEdge: (id: string) => void
  onDeleteEdge: (id: string) => void
}) {
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  // De-dup against persisted edges so the operator can override an
  // auto-edge by drawing one manually (or by deleting it — the user
  // override would be lost on reload since auto-edges aren't persisted,
  // but that's the simplest mental model for v1).
  const persistedKeys = useMemo(
    () => new Set(edges.map((e) => `${e.from}->${e.to}`)),
    [edges],
  )
  const visibleAuto = useMemo(
    () => autoEdges.filter((e) => !persistedKeys.has(`${e.from}->${e.to}`)),
    [autoEdges, persistedKeys],
  )
  return (
    <svg
      width={6000}
      height={6000}
      style={{ position: 'absolute', left: 0, top: 0, overflow: 'visible', pointerEvents: 'none' }}
    >
      <defs>
        <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--color-muted)" />
        </marker>
        <marker id="arrow-sel" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
          <path d="M0,0 L10,5 L0,10 z" fill="var(--color-accent)" />
        </marker>
      </defs>
      {edges.map((ed) => {
        const a = byId.get(ed.from); const b = byId.get(ed.to)
        if (!a || !b) return null
        const ax = a.x + a.w; const ay = a.y + a.h / 2
        const bx = b.x; const by = b.y + b.h / 2
        const mx = (ax + bx) / 2
        const d = `M ${ax} ${ay} C ${mx} ${ay} ${mx} ${by} ${bx} ${by}`
        const isSel = selectedEdge === ed.id
        return (
          <g key={ed.id} style={{ pointerEvents: 'auto' }}>
            <path d={d} stroke="transparent" strokeWidth={14} fill="none"
              onClick={(e) => { e.stopPropagation(); onSelectEdge(ed.id) }} />
            <path d={d}
              stroke={isSel ? 'var(--color-accent)' : 'var(--color-muted)'}
              strokeWidth={isSel ? 2 : 1.25}
              fill="none"
              markerEnd={isSel ? 'url(#arrow-sel)' : 'url(#arrow)'}
              style={{ pointerEvents: 'none' }}
            />
            {isSel && (
              <g
                transform={`translate(${(ax + bx) / 2}, ${(ay + by) / 2})`}
                onClick={(e) => { e.stopPropagation(); onDeleteEdge(ed.id) }}
                style={{ cursor: 'pointer' }}
              >
                <circle r={9} fill="var(--color-bg)" stroke="var(--color-accent)" />
                <text x={0} y={4} textAnchor="middle" fontSize={11} fill="var(--color-accent)">×</text>
              </g>
            )}
          </g>
        )
      })}
      {visibleAuto.map((ed) => {
        const a = byId.get(ed.from); const b = byId.get(ed.to)
        if (!a || !b) return null
        const ax = a.x + a.w; const ay = a.y + a.h / 2
        const bx = b.x; const by = b.y + b.h / 2
        const mx = (ax + bx) / 2
        const d = `M ${ax} ${ay} C ${mx} ${ay} ${mx} ${by} ${bx} ${by}`
        return (
          <g key={ed.id} style={{ pointerEvents: 'none' }}>
            <path d={d}
              stroke="var(--color-accent)"
              strokeOpacity={0.55}
              strokeWidth={1.25}
              strokeDasharray="5 4"
              fill="none"
              markerEnd="url(#arrow-sel)"
            />
          </g>
        )
      })}
      {liveLink && (() => {
        const src = byId.get(liveLink.from)
        if (!src) return null
        const ax = src.x + src.w; const ay = src.y + src.h / 2
        const bx = liveLink.x; const by = liveLink.y
        const mx = (ax + bx) / 2
        const d = `M ${ax} ${ay} C ${mx} ${ay} ${mx} ${by} ${bx} ${by}`
        return (
          <path d={d} stroke="var(--color-accent)" strokeWidth={1.5}
            strokeDasharray="4 3" fill="none"
            markerEnd="url(#arrow-sel)"
            style={{ pointerEvents: 'none' }}
          />
        )
      })()}
    </svg>
  )
}

// ---------- markdown export ----------

/**
 * Walk the graph in topological order (best-effort — falls back to
 * original order if cycles are present) and emit a Markdown report
 * grouping nodes into connected components. Operator notes (node.body)
 * and finding metadata (CVSS, status) are inlined so the export is a
 * standalone deliverable.
 */
function buildMarkdownExport({
  engagement, nodes, edges, summaryByRel,
}: {
  engagement: string
  nodes: BoardNode[]
  edges: BoardEdge[]
  summaryByRel: Map<string, FindingSummary>
}): string {
  const components = connectedComponents(nodes, edges)
  const lines: string[] = []
  lines.push(`# Attack chain — ${engagement}`)
  lines.push('')
  lines.push(`Generated ${new Date().toISOString()}`)
  lines.push('')
  lines.push(`${nodes.length} cards · ${edges.length} edges · ${components.length} chain(s)`)
  lines.push('')

  components.forEach((compIds, i) => {
    const compNodes = compIds.map((id) => nodes.find((n) => n.id === id)).filter((n): n is BoardNode => !!n)
    if (compNodes.length === 0) return
    const ordered = topologicalOrder(compNodes, edges)
    lines.push(`## Chain ${i + 1}`)
    lines.push('')
    ordered.forEach((n, idx) => {
      const meta = n.rel ? summaryByRel.get(n.rel) : undefined
      const bits: string[] = []
      if (typeof meta?.cvss === 'number') bits.push(`CVSS ${meta.cvss.toFixed(1)}`)
      if (meta?.status) bits.push(meta.status)
      if (meta?.is_chain) bits.push('chain')
      const suffix = bits.length ? ` — ${bits.join(' · ')}` : ''
      lines.push(`### ${idx + 1}. ${n.label}${suffix}`)
      if (n.rel) lines.push(`*${n.rel}*`)
      lines.push('')
      lines.push(n.body.trim() || '_no notes_')
      lines.push('')
      if (idx < ordered.length - 1) {
        lines.push('↓')
        lines.push('')
      }
    })
  })
  return lines.join('\n')
}

function connectedComponents(nodes: BoardNode[], edges: BoardEdge[]): string[][] {
  const adj = new Map<string, Set<string>>()
  for (const n of nodes) adj.set(n.id, new Set())
  for (const e of edges) {
    adj.get(e.from)?.add(e.to)
    adj.get(e.to)?.add(e.from)
  }
  const seen = new Set<string>()
  const out: string[][] = []
  for (const n of nodes) {
    if (seen.has(n.id)) continue
    const stack = [n.id]
    const comp: string[] = []
    while (stack.length) {
      const cur = stack.pop()!
      if (seen.has(cur)) continue
      seen.add(cur)
      comp.push(cur)
      for (const next of adj.get(cur) ?? []) if (!seen.has(next)) stack.push(next)
    }
    out.push(comp)
  }
  // Largest chains first — readers care about the meatiest path.
  out.sort((a, b) => b.length - a.length)
  return out
}

function topologicalOrder(nodes: BoardNode[], edges: BoardEdge[]): BoardNode[] {
  const nodeSet = new Set(nodes.map((n) => n.id))
  const indegree = new Map<string, number>()
  for (const n of nodes) indegree.set(n.id, 0)
  const succ = new Map<string, string[]>()
  for (const n of nodes) succ.set(n.id, [])
  for (const e of edges) {
    if (!nodeSet.has(e.from) || !nodeSet.has(e.to)) continue
    succ.get(e.from)!.push(e.to)
    indegree.set(e.to, (indegree.get(e.to) ?? 0) + 1)
  }
  const order: string[] = []
  const queue: string[] = nodes.filter((n) => (indegree.get(n.id) ?? 0) === 0).map((n) => n.id)
  while (queue.length) {
    const cur = queue.shift()!
    order.push(cur)
    for (const next of succ.get(cur) ?? []) {
      indegree.set(next, (indegree.get(next) ?? 0) - 1)
      if (indegree.get(next) === 0) queue.push(next)
    }
  }
  // Append any cycle remainders so they're not lost.
  for (const n of nodes) {
    if (!order.includes(n.id)) order.push(n.id)
  }
  const byId = new Map(nodes.map((n) => [n.id, n]))
  return order.map((id) => byId.get(id)).filter((n): n is BoardNode => !!n)
}
