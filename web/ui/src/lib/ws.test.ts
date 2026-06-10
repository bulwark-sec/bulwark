import { act, cleanup, renderHook } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import { useUiStore } from './store'
import { useEventStream } from './ws'

/** jsdom has no WebSocket — a controllable fake the tests drive by hand. */
class FakeWebSocket {
  static instances: FakeWebSocket[] = []

  url: string
  closed = false
  onopen: ((ev: unknown) => void) | null = null
  onmessage: ((ev: { data: string }) => void) | null = null
  onerror: ((ev: unknown) => void) | null = null
  onclose: ((ev: unknown) => void) | null = null

  constructor(url: string) {
    this.url = url
    FakeWebSocket.instances.push(this)
  }

  close(): void {
    this.closed = true
  }

  emitOpen(): void {
    this.onopen?.({})
  }

  emitMessage(data: string): void {
    this.onmessage?.({ data })
  }

  emitClose(): void {
    this.onclose?.({})
  }
}

beforeEach(() => {
  FakeWebSocket.instances = []
  vi.stubGlobal('WebSocket', FakeWebSocket)
  useUiStore.setState({ engagementId: null, events: [] })
})

afterEach(() => {
  // Unmount any rendered hooks so the shared, ref-counted WebSocket is
  // released (refCount → 0) between tests — otherwise module-level state
  // leaks across tests and the second test never opens a socket.
  cleanup()
  vi.unstubAllGlobals()
  vi.useRealTimers()
})

describe('useEventStream — status', () => {
  it('starts connecting and flips to open on the socket open event', () => {
    const { result } = renderHook(() => useEventStream())
    expect(result.current).toBe('connecting')
    act(() => FakeWebSocket.instances[0].emitOpen())
    expect(result.current).toBe('open')
  })

  it('opens the socket against a ws:// URL', () => {
    renderHook(() => useEventStream())
    expect(FakeWebSocket.instances).toHaveLength(1)
    expect(FakeWebSocket.instances[0].url).toMatch(/^ws:\/\/.*\/ws\/events$/)
  })
})

describe('useEventStream — messages', () => {
  it('parses a JSON message into the event store', () => {
    renderHook(() => useEventStream())
    act(() =>
      FakeWebSocket.instances[0].emitMessage(
        JSON.stringify({ type: 'tool.call', name: 'recon' }),
      ),
    )
    const events = useUiStore.getState().events
    expect(events).toHaveLength(1)
    expect(events[0]).toMatchObject({ type: 'tool.call', name: 'recon' })
  })

  it('ignores a non-JSON message instead of throwing', () => {
    renderHook(() => useEventStream())
    act(() => FakeWebSocket.instances[0].emitMessage('<<not json>>'))
    expect(useUiStore.getState().events).toHaveLength(0)
  })

  it('drops the WS subscription handshake instead of logging it as an event', () => {
    // The backend sends {type:"subscribed"} on connect — a protocol
    // handshake, not agent activity. It must not land in the event log
    // (otherwise the idle Run page shows "NOW DOING: subscribed").
    renderHook(() => useEventStream())
    act(() =>
      FakeWebSocket.instances[0].emitMessage(JSON.stringify({ type: 'subscribed' })),
    )
    expect(useUiStore.getState().events).toHaveLength(0)
  })
})

describe('useEventStream — reconnect & cleanup', () => {
  it('reconnects 2s after an unexpected close', () => {
    vi.useFakeTimers()
    renderHook(() => useEventStream())
    act(() => FakeWebSocket.instances[0].emitClose())
    // no new socket until the 2s backoff elapses
    expect(FakeWebSocket.instances).toHaveLength(1)
    act(() => vi.advanceTimersByTime(2000))
    expect(FakeWebSocket.instances).toHaveLength(2)
  })

  it('closes the socket on unmount', () => {
    const { unmount } = renderHook(() => useEventStream())
    const socket = FakeWebSocket.instances[0]
    unmount()
    expect(socket.closed).toBe(true)
  })

  it('cancels a pending reconnect when unmounted', () => {
    vi.useFakeTimers()
    const { unmount } = renderHook(() => useEventStream())
    act(() => FakeWebSocket.instances[0].emitClose()) // schedules reconnect
    unmount() // cleanup must clear the pending timer
    act(() => vi.advanceTimersByTime(5000))
    expect(FakeWebSocket.instances).toHaveLength(1)
  })
})

describe('useEventStream — shared connection & dedup', () => {
  it('shares ONE socket across multiple hook instances', () => {
    const a = renderHook(() => useEventStream())
    const b = renderHook(() => useEventStream())
    // Both /run and /vault mounting the hook must NOT open two sockets.
    expect(FakeWebSocket.instances).toHaveLength(1)
    // One server event lands exactly once (not twice).
    act(() =>
      FakeWebSocket.instances[0].emitMessage(
        JSON.stringify({ type: 'tool.call', seq: 1, name: 'recon' }),
      ),
    )
    expect(useUiStore.getState().events).toHaveLength(1)
    a.unmount()
    b.unmount()
  })

  it('dedups events whose server seq was already delivered', () => {
    renderHook(() => useEventStream())
    const ws = FakeWebSocket.instances[0]
    const before = useUiStore.getState().events.length
    // High seqs so this test is independent of any prior (seq-less) test.
    act(() => ws.emitMessage(JSON.stringify({ type: 'tool.call', seq: 5000 })))
    act(() => ws.emitMessage(JSON.stringify({ type: 'tool.call', seq: 5000 }))) // replay
    act(() => ws.emitMessage(JSON.stringify({ type: 'tool.call', seq: 5001 })))
    // 5000 counted once + 5001 = 2 appended; the replayed 5000 is dropped.
    expect(useUiStore.getState().events.length - before).toBe(2)
  })
})
