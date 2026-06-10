import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/api', () => ({
  apiGet: vi.fn(async () => ({ engagements: [] })),
}))

const { default: BoardPage } = await import('./Board')

afterEach(cleanup)

describe('BoardPage render', () => {
  it('mounts and shows the no-engagement onboarding state', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <BoardPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('No engagement yet')).toBeTruthy()
  })
})
