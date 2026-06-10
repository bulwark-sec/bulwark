// Board persistence — per-engagement whiteboard state in localStorage.
//
// Split out of routes/Board.tsx so the route file only exports a component
// (react-refresh) and the persistence is unit-testable in isolation. Keyed
// `hellhound.board.<engagement>`; backend persistence (.board.json in the
// vault) is a follow-up.

export type BoardNode = {
  id: string
  label: string
  body: string
  x: number; y: number
  w: number; h: number
  kind: 'finding' | 'manual'
  rel?: string
}
export type BoardEdge = { id: string; from: string; to: string }
export type BoardState = { nodes: BoardNode[]; edges: BoardEdge[] }

export const NODE_W_DEFAULT = 220
export const NODE_H_FINDING = 96
export const NODE_H_MANUAL = 140

export const EMPTY_BOARD: BoardState = { nodes: [], edges: [] }

const BOARD_KEY_PREFIX = 'hellhound.board.'
// Cap retained per-engagement boards so the keys don't accumulate forever
// across every engagement ever opened (each board is a full localStorage
// entry). (4C.)
const MAX_BOARD_KEYS = 20

const storageKey = (engagement: string) => `${BOARD_KEY_PREFIX}${engagement}`

function boardKeys(): string[] {
  const keys: string[] = []
  for (let i = 0; i < window.localStorage.length; i++) {
    const k = window.localStorage.key(i)
    if (k && k.startsWith(BOARD_KEY_PREFIX)) keys.push(k)
  }
  return keys
}

function normaliseNode(n: Partial<BoardNode>): BoardNode {
  const kind: BoardNode['kind'] = n.kind === 'manual' ? 'manual' : 'finding'
  return {
    id: String(n.id ?? ''),
    label: String(n.label ?? ''),
    body: typeof n.body === 'string' ? n.body : '',
    x: typeof n.x === 'number' ? n.x : 0,
    y: typeof n.y === 'number' ? n.y : 0,
    w: typeof n.w === 'number' ? n.w : NODE_W_DEFAULT,
    h: typeof n.h === 'number'
      ? n.h
      : kind === 'manual' ? NODE_H_MANUAL : NODE_H_FINDING,
    kind,
    rel: typeof n.rel === 'string' ? n.rel : undefined,
  }
}

export function loadBoard(engagement: string): BoardState {
  if (typeof window === 'undefined') return EMPTY_BOARD
  try {
    const raw = window.localStorage.getItem(storageKey(engagement))
    if (!raw) return EMPTY_BOARD
    const parsed: unknown = JSON.parse(raw)
    if (!parsed || typeof parsed !== 'object') return EMPTY_BOARD
    const obj = parsed as { nodes?: unknown; edges?: unknown }
    const nodes = Array.isArray(obj.nodes)
      ? (obj.nodes as Partial<BoardNode>[])
          .map(normaliseNode)
          .filter((n) => n.id.length > 0)
      : []
    const edges = Array.isArray(obj.edges) ? (obj.edges as BoardEdge[]) : []
    return { nodes, edges }
  } catch {
    return EMPTY_BOARD
  }
}

// Remove other engagements' boards until the retained count is within the cap.
// localStorage has no timestamps, so eviction order is best-effort (insertion
// order via key()); the current board is always kept.
function pruneBoardKeys(keep: string): void {
  const others = boardKeys().filter((k) => k !== keep)
  let removable = others.length + 1 - MAX_BOARD_KEYS // +1: `keep` counts too
  for (const k of others) {
    if (removable <= 0) break
    window.localStorage.removeItem(k)
    removable -= 1
  }
}

export function persistBoard(engagement: string, state: BoardState): void {
  if (typeof window === 'undefined') return
  const key = storageKey(engagement)
  const payload = JSON.stringify(state)
  try {
    window.localStorage.setItem(key, payload)
  } catch {
    // Quota exceeded (large board × many engagements) or storage disabled.
    // Never let this throw out of a pointerup handler. Evict other boards to
    // reclaim space and retry once; if it still fails, the board stays in
    // memory and we drop the persist silently.
    for (const k of boardKeys()) {
      if (k !== key) window.localStorage.removeItem(k)
    }
    try {
      window.localStorage.setItem(key, payload)
    } catch {
      return
    }
  }
  pruneBoardKeys(key)
}
