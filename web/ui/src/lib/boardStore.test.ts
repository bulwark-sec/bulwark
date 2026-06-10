import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { loadBoard, persistBoard } from '@/lib/boardStore'

const PREFIX = 'hellhound.board.'

function boardKeyCount(): number {
  let n = 0
  for (let i = 0; i < window.localStorage.length; i++) {
    const k = window.localStorage.key(i)
    if (k && k.startsWith(PREFIX)) n += 1
  }
  return n
}

beforeEach(() => {
  window.localStorage.clear()
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('Board persistence (4C)', () => {
  it('round-trips a board through localStorage', () => {
    persistBoard('eng-A', { nodes: [], edges: [] })
    expect(loadBoard('eng-A')).toEqual({ nodes: [], edges: [] })
  })

  it('never throws when setItem fails (quota exceeded)', () => {
    vi.spyOn(window.localStorage, 'setItem').mockImplementation(() => {
      throw new DOMException('quota', 'QuotaExceededError')
    })
    // Must not propagate out of the (pointerup) caller.
    expect(() => persistBoard('eng-A', { nodes: [], edges: [] })).not.toThrow()
  })

  it('evicts other boards and retries when the first write throws', () => {
    // Seed an old board, then make the FIRST setItem throw (quota) but allow
    // the retry to succeed — the eviction path must reclaim space.
    window.localStorage.setItem(`${PREFIX}old`, '{"nodes":[],"edges":[]}')
    const real = window.localStorage.setItem.bind(window.localStorage)
    let firstCall = true
    vi.spyOn(window.localStorage, 'setItem').mockImplementation((k: string, v: string) => {
      if (firstCall) {
        firstCall = false
        throw new DOMException('quota', 'QuotaExceededError')
      }
      real(k, v)
    })
    persistBoard('eng-new', { nodes: [], edges: [] })
    expect(loadBoard('eng-new')).toEqual({ nodes: [], edges: [] })
    // The old board was evicted to make room.
    expect(window.localStorage.getItem(`${PREFIX}old`)).toBeNull()
  })

  it('caps the number of retained board keys', () => {
    for (let i = 0; i < 30; i++) {
      persistBoard(`eng-${i}`, { nodes: [], edges: [] })
    }
    expect(boardKeyCount()).toBeLessThanOrEqual(20)
    // The most recent engagement is still present.
    expect(loadBoard('eng-29')).toEqual({ nodes: [], edges: [] })
  })
})
