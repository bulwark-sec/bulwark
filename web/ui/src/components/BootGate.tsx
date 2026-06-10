/**
 * BootGate — blocks the App from mounting until the FastAPI sidecar
 * responds on /health. The Tauri shell launches the Python sidecar in
 * parallel with the web view; PyInstaller-packaged uvicorn can take
 * 5-8 seconds to boot, during which every initial query fails silently
 * and the user sees an empty Vault / dead demo button / "all my data
 * is gone" panic. We poll /health every 400ms (no cache thanks to
 * no-store) and only render children once we get 200.
 */

import { useEffect, useState } from 'react'

import { BulwarkSplash } from '@/components/BulwarkSplash'

const POLL_MS = 400
const TIMEOUT_MS = 30_000  // 30s upper bound — gives up to ~75 attempts

type State = 'booting' | 'ready' | 'failed'

export function BootGate({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<State>('booting')
  const [attempts, setAttempts] = useState(0)

  useEffect(() => {
    if (state !== 'booting') return
    let cancelled = false
    const start = Date.now()

    const poll = async () => {
      if (cancelled) return
      try {
        const res = await fetch('/health', { cache: 'no-store' })
        if (cancelled) return
        if (res.ok) {
          setState('ready')
          return
        }
      } catch {
        // Connection refused → sidecar still booting. Swallow and retry.
      }
      setAttempts((n) => n + 1)
      if (Date.now() - start > TIMEOUT_MS) {
        setState('failed')
        return
      }
      setTimeout(poll, POLL_MS)
    }
    void poll()

    return () => {
      cancelled = true
    }
  }, [state])

  if (state === 'ready') return <>{children}</>
  if (state === 'failed') {
    return (
      <BulwarkSplash
        title="Backend never came up"
        subtitle="The sidecar didn't respond after 30s. Check the desktop log at
~/.local/share/ch.bulwark-sec.bulwark/logs/BULWARK.log."
        showRetry
        onRetry={() => {
          setAttempts(0)
          setState('booting')
        }}
      />
    )
  }
  return (
    <BulwarkSplash
      title="Starting BULWARK"
      subtitle={
        attempts < 3
          ? 'Booting the sidecar…'
          : `Still waiting · ${attempts} attempts`
      }
    />
  )
}
