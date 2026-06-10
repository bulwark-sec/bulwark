// useEventStream — streams /ws/events into the Zustand store.
//
// A SINGLE WebSocket is shared by every hook instance (ref-counted): the
// socket opens on the first subscriber and closes on the last. This fixes the
// double-append that happened when /run and /vault each mounted their own
// socket. Events carry a server-assigned `seq`; the backlog replayed on
// reconnect repeats already-seen seqs, so we dedup on it — no more timeline
// double-counting after a WS blip. Auto-reconnects with a fixed 2s backoff
// (BULWARK is single-operator local: the server is either up or it isn't).

import { useEffect, useState } from 'react'

import { useUiStore, type EventRecord } from '@/lib/store'

export type WsStatus = 'connecting' | 'open' | 'closed' | 'error'

type StatusListener = (s: WsStatus) => void

// --- module-level shared-connection state --------------------------------
let sharedWs: WebSocket | null = null
let refCount = 0
let reconnectTimer: ReturnType<typeof setTimeout> | null = null
let closing = false
let currentPath = '/ws/events'
let lastStatus: WsStatus = 'connecting'
// Highest server seq delivered to the store. Anything <= this is a backlog
// replay or duplicate and is dropped. -1 so the very first event (seq 0) lands.
let lastSeenSeq = -1
const listeners = new Set<StatusListener>()

function broadcast(s: WsStatus): void {
  lastStatus = s
  listeners.forEach((cb) => cb(s))
}

function openSocket(): void {
  // Don't open a second socket if one is already CONNECTING (0) or OPEN (1).
  // Numeric literals per the WS spec — some test stubs omit the statics.
  if (sharedWs && (sharedWs.readyState === 0 || sharedWs.readyState === 1)) return

  broadcast('connecting')
  const url = new URL(currentPath, window.location.href)
  url.protocol = url.protocol.replace('http', 'ws')
  const ws = new WebSocket(url.toString())
  sharedWs = ws

  ws.onopen = () => broadcast('open')
  ws.onmessage = (e) => {
    try {
      const event = JSON.parse(e.data) as EventRecord
      // {type:"subscribed"} is the connect handshake, not agent activity.
      if (event.type === 'subscribed') return
      const seq = typeof event.seq === 'number' ? event.seq : undefined
      if (seq !== undefined) {
        if (seq <= lastSeenSeq) return // backlog replay / duplicate
        lastSeenSeq = seq
      }
      useUiStore.getState().appendEvent(event)
    } catch {
      // Non-JSON server message — ignore.
    }
  }
  ws.onerror = () => broadcast('error')
  ws.onclose = () => {
    broadcast('closed')
    // Only reconnect if subscribers remain and we didn't close on purpose.
    if (!closing && refCount > 0) {
      reconnectTimer = setTimeout(openSocket, 2000)
    }
  }
}

function acquireStream(path: string, cb: StatusListener): () => void {
  currentPath = path
  listeners.add(cb)
  refCount += 1
  if (refCount === 1) {
    closing = false
    openSocket()
  }
  cb(lastStatus)

  return () => {
    listeners.delete(cb)
    refCount -= 1
    if (refCount <= 0) {
      refCount = 0
      closing = true
      if (reconnectTimer) {
        clearTimeout(reconnectTimer)
        reconnectTimer = null
      }
      sharedWs?.close()
      sharedWs = null
    }
  }
}

export function useEventStream(path: string = '/ws/events'): WsStatus {
  const [status, setStatus] = useState<WsStatus>(lastStatus)
  useEffect(() => acquireStream(path, setStatus), [path])
  return status
}
