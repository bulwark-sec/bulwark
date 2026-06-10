import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useUiStore, type EventRecord } from '@/lib/store'

// The render-path deps we don't want to actually hit: the WS hook (no real
// socket) and the API layer (no fetch). The store + query wiring is real.
vi.mock('@/lib/ws', () => ({ useEventStream: () => 'open' }))
vi.mock('@/lib/api', () => ({
  apiGet: vi.fn(async () => ({ engagement_id: 'eng-x', state: 'running', started_at: 0 })),
  apiPost: vi.fn(async () => ({})),
}))

// Imported AFTER the mocks so RunPage picks them up.
const { default: RunPage } = await import('./Run')

function renderRun() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <RunPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

let _id = 1
function ev(e: Record<string, unknown> & { type: string }): EventRecord {
  return { _id: _id++, ...e } as EventRecord
}

beforeEach(() => {
  useUiStore.setState({ engagementId: null, events: [], focusedItem: null })
})
afterEach(cleanup)

describe('RunPage render', () => {
  it('shows the empty state when no engagement is active', () => {
    renderRun()
    expect(screen.getByText('No engagement spawned yet')).toBeTruthy()
  })

  it('renders the stat cards with values derived from the live events', () => {
    useUiStore.setState({
      engagementId: 'eng-abc',
      events: [
        ev({ type: 'step.start', step: 0, max_steps: 30 }),
        ev({ type: 'tool.call', name: 'recon', step: 0 }),
        ev({ type: 'tool.call', name: 'http', step: 1 }),
        ev({ type: 'tool.call', name: 'write_note', args: { kind: 'finding', rel: 'F-1' }, step: 1 }),
        ev({ type: 'budget.spent', spent_usd: 0.123, budget_usd: 5 }),
      ],
    })
    renderRun()
    // The four hero stat cards are present...
    expect(screen.getByText('Tools called')).toBeTruthy()
    expect(screen.getByText('Findings')).toBeTruthy()
    expect(screen.getByText('Spent')).toBeTruthy()
    // ...and the derived numbers are rendered: 3 tool.call → "3" appears, the
    // spent value is formatted from budget.spent.
    expect(screen.getAllByText('3').length).toBeGreaterThan(0)
    expect(screen.getByText('$0.123')).toBeTruthy()
  })

  it('renders the live event timeline rows', () => {
    useUiStore.setState({
      engagementId: 'eng-abc',
      events: [ev({ type: 'tool.call', name: 'recon', step: 0 })],
    })
    renderRun()
    // The feed renders the tool name somewhere in the timeline.
    expect(screen.getAllByText(/recon/i).length).toBeGreaterThan(0)
  })
})
