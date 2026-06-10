import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it, vi } from 'vitest'

vi.mock('@/lib/api', () => ({
  apiGet: vi.fn(async () => ({ engagements: [] })),
}))

const { default: VaultPage } = await import('./Vault')

afterEach(cleanup)

describe('VaultPage render', () => {
  it('mounts and shows the empty-vault state when there are no engagements', async () => {
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <VaultPage />
        </MemoryRouter>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('Vault is empty')).toBeTruthy()
  })
})
