import { describe, expect, it } from 'vitest'

import {
  type GraphData,
  type GraphNode,
  graphBounds,
  layoutGraph,
} from '@/lib/graphLayout'

function node(partial: Partial<GraphNode> & Pick<GraphNode, 'id' | 'kind' | 'label'>): GraphNode {
  return partial
}

const STATS = { nodes: 0, edges: 0, by_kind: {}, max_cvss: null, chains: 0 }

describe('layoutGraph (dagre)', () => {
  it('columns run left-to-right by kind even with no edges (rails pin them)', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'cred:a', kind: 'cred', label: 'admin' }),
        node({ id: 'host:h', kind: 'host', label: 'h' }),
        node({ id: 'svc:h:443', kind: 'service', label: '443/https', host: 'h', port: 443 }),
        node({ id: 'find:F-001', kind: 'finding', label: 'F-001', cvss: 8 }),
        node({ id: 'hyp:1', kind: 'hypothesis', label: 'pivot', overlay: true }),
      ],
      edges: [],
      stats: STATS,
    }
    const byId = new Map(layoutGraph(data).map((n) => [n.id, n]))
    const x = (id: string) => byId.get(id)!.x
    expect(x('cred:a')).toBeLessThan(x('host:h'))
    expect(x('host:h')).toBeLessThan(x('svc:h:443'))
    expect(x('svc:h:443')).toBeLessThan(x('find:F-001'))
    expect(x('find:F-001')).toBeLessThan(x('hyp:1'))
  })

  it('keeps an attack path flowing rightward (cred → host → service ← finding)', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'cred:a', kind: 'cred', label: 'admin' }),
        node({ id: 'host:h', kind: 'host', label: 'h' }),
        node({ id: 'svc:h:443', kind: 'service', label: '443', host: 'h', port: 443 }),
        node({ id: 'find:F-001', kind: 'finding', label: 'F-001', cvss: 8 }),
      ],
      edges: [
        { from: 'cred:a', to: 'host:h', kind: 'on' },
        { from: 'host:h', to: 'svc:h:443', kind: 'runs' },
        { from: 'find:F-001', to: 'svc:h:443', kind: 'affects' },
      ],
      stats: STATS,
    }
    const byId = new Map(layoutGraph(data).map((n) => [n.id, n]))
    const x = (id: string) => byId.get(id)!.x
    // affects is oriented service→finding for layout, so the finding still
    // lands to the RIGHT of the service it lands on.
    expect(x('cred:a')).toBeLessThan(x('host:h'))
    expect(x('host:h')).toBeLessThan(x('svc:h:443'))
    expect(x('svc:h:443')).toBeLessThan(x('find:F-001'))
  })

  it('stacks same-kind nodes without identical positions', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'host:a', kind: 'host', label: 'a' }),
        node({ id: 'host:b', kind: 'host', label: 'b' }),
      ],
      edges: [],
      stats: STATS,
    }
    const byId = new Map(layoutGraph(data).map((n) => [n.id, n]))
    const a = byId.get('host:a')!
    const b = byId.get('host:b')!
    expect(a.y).not.toBe(b.y) // distinct rows
  })

  it('is deterministic — same input yields identical positions', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'host:a', kind: 'host', label: 'a' }),
        node({ id: 'svc:a:80', kind: 'service', label: '80', host: 'a', port: 80 }),
      ],
      edges: [{ from: 'host:a', to: 'svc:a:80', kind: 'runs' }],
      stats: STATS,
    }
    expect(layoutGraph(data)).toEqual(layoutGraph(data))
  })

  it('places an authored hypothesis attached to a finding furthest right', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'find:F-001', kind: 'finding', label: 'F-001', cvss: 8 }),
        node({ id: 'hyp:1', kind: 'hypothesis', label: 'SSRF', overlay: true }),
      ],
      edges: [{ from: 'find:F-001', to: 'hyp:1', kind: 'relates' }],
      stats: STATS,
    }
    const byId = new Map(layoutGraph(data).map((n) => [n.id, n]))
    expect(byId.get('find:F-001')!.x).toBeLessThan(byId.get('hyp:1')!.x)
  })

  it('graphBounds spans the laid-out nodes', () => {
    const data: GraphData = {
      nodes: [
        node({ id: 'host:a', kind: 'host', label: 'a' }),
        node({ id: 'find:x', kind: 'finding', label: 'x', cvss: 5 }),
      ],
      edges: [],
      stats: STATS,
    }
    const positioned = layoutGraph(data)
    const b = graphBounds(positioned)
    expect(b.w).toBeGreaterThan(0)
    expect(b.h).toBeGreaterThan(0)
  })

  it('ignores nodes of an unknown future kind without throwing', () => {
    const data = {
      nodes: [
        node({ id: 'host:a', kind: 'host', label: 'a' }),
        { id: 'weird:1', kind: 'galaxy', label: 'z' } as unknown as GraphNode,
      ],
      edges: [],
      stats: STATS,
    }
    expect(() => layoutGraph(data)).not.toThrow()
    expect(layoutGraph(data)).toHaveLength(1)
  })

  it('returns empty for an empty graph', () => {
    expect(layoutGraph({ nodes: [], edges: [], stats: STATS })).toEqual([])
  })
})
