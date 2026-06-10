// Pure derivations over the live event stream, extracted from Run.tsx so the
// hot-path list logic (stats, findings, filtering) is unit-testable in
// isolation rather than only exercised through a full render.

import type { EventRecord } from '@/lib/store'

export type Stats = {
  step: number
  maxSteps: number
  toolCalls: number
  findings: number
  budgetSpent: number
  budgetTotal: number
}

export function deriveStats(events: EventRecord[]): Stats {
  const s: Stats = {
    step: 0, maxSteps: 0, toolCalls: 0,
    findings: 0, budgetSpent: 0, budgetTotal: 0,
  }
  for (const e of events) {
    if (typeof e.step === 'number' && e.step > s.step) s.step = e.step
    if (e.type === 'step.start' && typeof e.max_steps === 'number') s.maxSteps = e.max_steps
    if (e.type === 'tool.call') s.toolCalls += 1
    if (typeof e.spent_usd === 'number') s.budgetSpent = e.spent_usd
    if (typeof e.budget_usd === 'number') s.budgetTotal = e.budget_usd
    if (typeof e.total_usd === 'number') s.budgetSpent = e.total_usd
    if (e.type === 'chain.hypothesis') s.findings += 1
    if (e.type === 'tool.call' && e.name === 'write_note') {
      if (e.args && e.args.kind === 'finding') s.findings += 1
    }
  }
  return s
}

export type FindingHint = { kind: 'finding' | 'chain'; label: string; step?: number }

export function collectFindings(events: EventRecord[]): FindingHint[] {
  const out: FindingHint[] = []
  for (const e of events) {
    if (e.type === 'chain.hypothesis') {
      out.push({ kind: 'chain', label: String(e.name ?? 'chain hypothesis'), step: typeof e.step === 'number' ? e.step : undefined })
    }
    if (e.type === 'tool.call' && e.name === 'write_note') {
      const args = e.args
      if (args?.kind === 'finding') {
        out.push({ kind: 'finding', label: args.rel ?? 'finding', step: typeof e.step === 'number' ? e.step : undefined })
      }
    }
  }
  return out.slice(-8).reverse()  // most recent first, capped
}

export const EVENT_FILTERS = ['all', 'tool', 'step', 'budget', 'chain', 'engagement'] as const
export type EventFilter = (typeof EVENT_FILTERS)[number]

export function filterEvents(events: EventRecord[], filter: EventFilter): EventRecord[] {
  if (filter === 'all') return events
  return events.filter((e) => String(e.type).startsWith(filter))
}
