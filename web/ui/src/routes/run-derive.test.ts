import { describe, expect, it } from 'vitest'

import type { EventRecord } from '@/lib/store'

import { collectFindings, deriveStats, filterEvents } from './run-derive'

let _id = 1
function ev(e: Record<string, unknown> & { type: string }): EventRecord {
  return { _id: _id++, ...e } as EventRecord
}

describe('deriveStats', () => {
  it('tracks the max step, tool calls, and budget', () => {
    const stats = deriveStats([
      ev({ type: 'step.start', step: 0, max_steps: 30 }),
      ev({ type: 'tool.call', name: 'recon', step: 0 }),
      ev({ type: 'tool.call', name: 'http', step: 1 }),
      ev({ type: 'budget.spent', spent_usd: 0.42, budget_usd: 5 }),
      ev({ type: 'step.start', step: 2, max_steps: 30 }),
    ])
    expect(stats.step).toBe(2)
    expect(stats.maxSteps).toBe(30)
    expect(stats.toolCalls).toBe(2)
    expect(stats.budgetSpent).toBeCloseTo(0.42)
    expect(stats.budgetTotal).toBe(5)
  })

  it('counts findings from chain.hypothesis and write_note(kind=finding)', () => {
    const stats = deriveStats([
      ev({ type: 'chain.hypothesis', name: 'JWT → SSH' }),
      ev({ type: 'tool.call', name: 'write_note', args: { kind: 'finding', rel: 'F-1' } }),
      ev({ type: 'tool.call', name: 'write_note', args: { kind: 'host', rel: 'H-1' } }), // not a finding
    ])
    expect(stats.findings).toBe(2)
  })

  it('prefers total_usd over spent_usd for the final spend', () => {
    const stats = deriveStats([
      ev({ type: 'budget.spent', spent_usd: 1 }),
      ev({ type: 'session.end', total_usd: 1.93 }),
    ])
    expect(stats.budgetSpent).toBeCloseTo(1.93)
  })
})

describe('collectFindings', () => {
  it('returns findings + chains, most recent first, capped at 8', () => {
    const events: EventRecord[] = []
    for (let i = 0; i < 12; i++) {
      events.push(ev({ type: 'tool.call', name: 'write_note', args: { kind: 'finding', rel: `F-${i}` }, step: i }))
    }
    const out = collectFindings(events)
    expect(out).toHaveLength(8)
    expect(out[0].label).toBe('F-11')       // most recent first
    expect(out.every((f) => f.kind === 'finding')).toBe(true)
  })

  it('labels chain hypotheses', () => {
    const out = collectFindings([ev({ type: 'chain.hypothesis', name: 'alg=none → root', step: 4 })])
    expect(out).toEqual([{ kind: 'chain', label: 'alg=none → root', step: 4 }])
  })
})

describe('filterEvents', () => {
  const events = [
    ev({ type: 'tool.call' }), ev({ type: 'tool.result' }),
    ev({ type: 'step.start' }), ev({ type: 'budget.spent' }),
    ev({ type: 'chain.hypothesis' }),
  ]
  it('returns everything for "all"', () => {
    expect(filterEvents(events, 'all')).toHaveLength(5)
  })
  it('prefix-matches the event type', () => {
    expect(filterEvents(events, 'tool').map((e) => e.type)).toEqual(['tool.call', 'tool.result'])
    expect(filterEvents(events, 'chain').map((e) => e.type)).toEqual(['chain.hypothesis'])
  })
})
