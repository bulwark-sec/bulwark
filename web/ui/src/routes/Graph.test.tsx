import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { GraphData } from '@/lib/graphLayout'

const GRAPH: GraphData = {
  nodes: [
    { id: 'host:h', kind: 'host', label: 'h' },
    { id: 'svc:h:443', kind: 'service', label: '443/https', host: 'h', port: 443 },
    { id: 'find:F-001', kind: 'finding', label: 'F-001', title: 'SQLi', cvss: 8.6, status: 'confirmed' },
  ],
  edges: [
    { from: 'host:h', to: 'svc:h:443', kind: 'runs' },
    { from: 'find:F-001', to: 'svc:h:443', kind: 'affects' },
  ],
  stats: { nodes: 3, edges: 2, by_kind: {}, max_cvss: 8.6, chains: 0 },
}

const apiPost = vi.fn(async () => GRAPH)
vi.mock('@/lib/api', () => ({
  apiGet: vi.fn(async (path: string) => {
    if (path.includes('/api/graph/engagements/')) return GRAPH
    return { engagements: [{ name: 'eng-1', modified_at: 1 }] }
  }),
  apiPost: (path: string, body: unknown) => apiPost(path, body),
}))

const { default: GraphPage } = await import('./Graph')

function renderGraph() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={['/graph?engagement=eng-1']}>
        <GraphPage />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

afterEach(() => {
  apiPost.mockClear()
  cleanup()
})

describe('GraphPage authoring toolbar (G4)', () => {
  it('renders the derived nodes from the graph API', async () => {
    renderGraph()
    expect(await screen.findByText('F-001')).toBeTruthy()
    expect(screen.getByText('443/https')).toBeTruthy()
  })

  it('adds a hypothesis through the toolbar → POSTs the overlay op', async () => {
    renderGraph()
    await screen.findByText('F-001')

    fireEvent.click(screen.getByRole('button', { name: 'Add hypothesis (N)' }))
    const input = await screen.findByPlaceholderText(/SSRF/i)
    fireEvent.change(input, { target: { value: 'Lateral move' } })
    fireEvent.click(screen.getByRole('button', { name: 'Add' }))

    await waitFor(() => expect(apiPost).toHaveBeenCalledTimes(1))
    const [path, body] = apiPost.mock.calls[0] as [string, Record<string, unknown>]
    expect(path).toBe('/api/graph/engagements/eng-1/op')
    expect(body.op).toBe('add_hypothesis')
    expect(body.label).toBe('Lateral move')
  })

  it('does not POST an empty hypothesis', async () => {
    renderGraph()
    await screen.findByText('F-001')
    fireEvent.click(screen.getByRole('button', { name: 'Add hypothesis (N)' }))
    await screen.findByPlaceholderText(/SSRF/i)
    // Add is disabled with an empty label — clicking is a no-op.
    fireEvent.click(screen.getByRole('button', { name: 'Add' }))
    expect(apiPost).not.toHaveBeenCalled()
  })
})
