/**
 * Offensive attack-graph — types + hierarchical layout (G2, dagre rework).
 *
 * The backend (`/api/graph/engagements/{name}`) folds the vault + overlay
 * into a typed node/edge graph. This module mirrors that shape and lays it
 * out left-to-right with dagre (layout-only): an invisible per-kind "rail"
 * pins the columns to the offensive read order
 *
 *   cred → host → service → finding → hypothesis
 *
 * while dagre orders nodes within each column to minimise edge crossings
 * and spaces them organically. Layout is still a pure, deterministic
 * function of the data (dagre is deterministic for a given input order), so
 * the canvas is reproducible and testable.
 */

import dagre from '@dagrejs/dagre'

export type GraphKind = 'host' | 'service' | 'finding' | 'cred' | 'hypothesis'

export type GraphNode = {
  id: string
  kind: GraphKind
  label: string
  rel?: string | null
  // overlay (authored) nodes
  overlay?: boolean
  author?: string
  note?: string
  // finding-only
  title?: string
  cvss?: number | null
  status?: string | null
  severity?: string
  is_chain?: boolean
  // host-only
  ip?: string | null
  alive?: boolean | null
  tech_stack?: string[]
  // service-only
  port?: number | null
  protocol?: string | null
  service?: string | null
  banner?: string | null
  // cred-only
  source?: string | null
  verified?: boolean | null
  host?: string | null
}

export type GraphEdge = {
  from: string
  to: string
  kind: 'runs' | 'affects' | 'chain' | 'on' | 'path' | 'relates'
  overlay?: boolean
  note?: string
  author?: string
}

export type GraphStats = {
  nodes: number
  edges: number
  by_kind: Record<string, number>
  max_cvss: number | null
  chains: number
  overlay_nodes?: number
  overlay_edges?: number
}

export type GraphData = {
  nodes: GraphNode[]
  edges: GraphEdge[]
  stats: GraphStats
}

export type PositionedNode = GraphNode & { x: number; y: number; w: number; h: number }

// Column rank encodes the offensive read direction.
const KIND_RANK: Record<GraphKind, number> = {
  cred: 0, host: 1, service: 2, finding: 3, hypothesis: 4,
}
const KIND_ORDER = ['cred', 'host', 'service', 'finding', 'hypothesis'] as const

export const NODE_W = 222
export const NODE_H = 62
const NODE_H_FINDING = 76 // findings carry an extra meta line

const RAIL_PREFIX = '__rail__:'

function cvssOf(n: GraphNode): number {
  return typeof n.cvss === 'number' ? n.cvss : -1
}

/**
 * Stable per-kind pre-sort. dagre minimises crossings but breaks ties by
 * input order, so feeding findings CVSS-desc biases criticals upward when
 * the layout is otherwise free, and keeps the result deterministic.
 */
function presort(kind: GraphKind, nodes: GraphNode[]): GraphNode[] {
  const out = [...nodes]
  if (kind === 'finding') {
    out.sort((a, b) => cvssOf(b) - cvssOf(a) || a.label.localeCompare(b.label))
  } else if (kind === 'service') {
    out.sort(
      (a, b) => (a.host ?? '').localeCompare(b.host ?? '') || (a.port ?? 0) - (b.port ?? 0),
    )
  } else {
    out.sort((a, b) => a.label.localeCompare(b.label))
  }
  return out
}

function heightFor(kind: GraphKind): number {
  return kind === 'finding' ? NODE_H_FINDING : NODE_H
}

export function layoutGraph(data: GraphData): PositionedNode[] {
  const known = new Map<string, GraphNode>()
  for (const n of data.nodes) {
    if (n.kind in KIND_RANK) known.set(n.id, n)
  }
  if (known.size === 0) return []

  const g = new dagre.graphlib.Graph({ multigraph: true })
  g.setGraph({ rankdir: 'LR', nodesep: 26, ranksep: 52, marginx: 48, marginy: 48 })
  g.setDefaultEdgeLabel(() => ({}))

  // Invisible per-kind rails pin the columns regardless of which edges
  // happen to exist, so an unconnected node still lands in its kind's
  // column instead of drifting to rank 0. Rails sit on their own ranks
  // (chain minlen 2) and each node hangs off its rail at minlen 1 — every
  // edge length stays >= 1 (dagre mis-handles minlen 0).
  KIND_ORDER.forEach((kind, i) => {
    g.setNode(`${RAIL_PREFIX}${kind}`, { width: 1, height: 1 })
    if (i > 0) {
      g.setEdge(
        `${RAIL_PREFIX}${KIND_ORDER[i - 1]}`,
        `${RAIL_PREFIX}${kind}`,
        { minlen: 2, weight: 100 },
        `rail:${i}`,
      )
    }
  })

  // Add real nodes (pre-sorted per kind) + pin each to its kind rail.
  const byKind: Record<GraphKind, GraphNode[]> = {
    cred: [], host: [], service: [], finding: [], hypothesis: [],
  }
  for (const n of known.values()) byKind[n.kind].push(n)
  for (const kind of KIND_ORDER) {
    for (const n of presort(kind, byKind[kind])) {
      g.setNode(n.id, { width: NODE_W, height: heightFor(n.kind) })
      g.setEdge(`${RAIL_PREFIX}${kind}`, n.id, { minlen: 1, weight: 50 }, `pin:${n.id}`)
    }
  }

  // Real cross-kind edges, oriented low-kind → high-kind so they reinforce
  // the left-to-right flow and let dagre minimise crossings within columns.
  // Same-kind edges (e.g. chain finding→finding) are left out of ranking —
  // both endpoints already share a column via their rail.
  data.edges.forEach((e, i) => {
    const a = known.get(e.from)
    const b = known.get(e.to)
    if (!a || !b || KIND_RANK[a.kind] === KIND_RANK[b.kind]) return
    const [lo, hi] =
      KIND_RANK[a.kind] < KIND_RANK[b.kind] ? [e.from, e.to] : [e.to, e.from]
    g.setEdge(lo, hi, { minlen: 1, weight: 1 }, `e:${i}`)
  })

  dagre.layout(g)

  const positioned: PositionedNode[] = []
  for (const n of known.values()) {
    const meta = g.node(n.id)
    if (!meta) continue
    const w = NODE_W
    const h = heightFor(n.kind)
    positioned.push({ ...n, x: meta.x - w / 2, y: meta.y - h / 2, w, h })
  }
  return positioned
}

export type Bounds = { minX: number; minY: number; w: number; h: number }

/** Bounding box of a positioned layout — used to fit the view on first load. */
export function graphBounds(nodes: PositionedNode[]): Bounds {
  let minX = Infinity
  let minY = Infinity
  let maxX = -Infinity
  let maxY = -Infinity
  for (const n of nodes) {
    minX = Math.min(minX, n.x)
    minY = Math.min(minY, n.y)
    maxX = Math.max(maxX, n.x + n.w)
    maxY = Math.max(maxY, n.y + n.h)
  }
  if (!Number.isFinite(minX)) return { minX: 0, minY: 0, w: 0, h: 0 }
  return { minX, minY, w: maxX - minX, h: maxY - minY }
}
