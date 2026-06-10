/* eslint-disable react-refresh/only-export-components --
   the `toast` imperative API is intentionally co-located with the
   <ToastViewport> component. The rule only guards Vite fast-refresh
   granularity, not correctness. */
/**
 * Tiny toast system — built on framer-motion. ~80 LoC instead of adding
 * Sonner (5 KB, equally good, but one fewer dep is one fewer dep).
 *
 * Usage:
 *   import { toast } from '@/components/ui/Toast'
 *   toast.success('engagement started')
 *   toast.error('LLM call failed', { description: 'check your api key' })
 *
 * Mount <ToastViewport /> ONCE near the app root.
 */
import { useEffect, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { CheckCircle2, AlertTriangle, Info, X, XCircle } from 'lucide-react'

import { cn } from '@/lib/cn'

type Kind = 'success' | 'error' | 'warning' | 'info'

type ToastMsg = {
  id: number
  kind: Kind
  title: string
  description?: string
  /** ms before auto-dismiss; 0 = sticky. */
  duration?: number
}

type Listener = (msgs: ToastMsg[]) => void

let _id = 0
let _msgs: ToastMsg[] = []
const _listeners = new Set<Listener>()

function emit(): void {
  for (const l of _listeners) l(_msgs)
}

function push(kind: Kind, title: string, options?: { description?: string; duration?: number }): void {
  const id = ++_id
  const msg: ToastMsg = {
    id, kind, title,
    description: options?.description,
    duration: options?.duration ?? 4500,
  }
  _msgs = [..._msgs, msg]
  emit()
  if (msg.duration && msg.duration > 0) {
    setTimeout(() => dismiss(id), msg.duration)
  }
}

function dismiss(id: number): void {
  _msgs = _msgs.filter((m) => m.id !== id)
  emit()
}

export const toast = {
  success: (title: string, options?: { description?: string; duration?: number }) =>
    push('success', title, options),
  error:   (title: string, options?: { description?: string; duration?: number }) =>
    push('error',   title, options),
  warning: (title: string, options?: { description?: string; duration?: number }) =>
    push('warning', title, options),
  info:    (title: string, options?: { description?: string; duration?: number }) =>
    push('info',    title, options),
  dismiss,
}

const ICONS: Record<Kind, typeof CheckCircle2> = {
  success: CheckCircle2,
  error:   XCircle,
  warning: AlertTriangle,
  info:    Info,
}

// Tones picked to read well on BOTH the dark obsidian and the light
// canvas. The 600/700 borders sit nicely on either background; the
// translucent fill keeps the underlying theme color showing through.
const KIND_CLASSES: Record<Kind, string> = {
  success: 'border-emerald-600/70 bg-emerald-500/15 text-emerald-700 dark:text-emerald-100',
  error:   'border-red-600/70 bg-red-500/15 text-red-700 dark:text-red-100',
  warning: 'border-amber-600/70 bg-amber-500/15 text-amber-700 dark:text-amber-100',
  info:    'border-sky-600/70 bg-sky-500/15 text-sky-700 dark:text-sky-100',
}

export function ToastViewport() {
  const [msgs, setMsgs] = useState<ToastMsg[]>([])
  useEffect(() => {
    const sub: Listener = (m) => setMsgs([...m])
    _listeners.add(sub)
    sub(_msgs)
    return () => { _listeners.delete(sub) }
  }, [])
  return (
    <div className="pointer-events-none fixed inset-x-0 top-4 z-50 mx-auto flex max-w-md flex-col items-end gap-2 px-4 sm:right-4 sm:left-auto">
      <AnimatePresence>
        {msgs.map((m) => {
          const Icon = ICONS[m.kind]
          return (
            <motion.div
              key={m.id}
              initial={{ opacity: 0, y: -12, scale: 0.95 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              exit={{ opacity: 0, x: 24, scale: 0.95 }}
              transition={{ duration: 0.18, ease: 'easeOut' }}
              className={cn(
                'pointer-events-auto w-full max-w-md rounded border px-3 py-2.5 shadow-xl',
                KIND_CLASSES[m.kind],
              )}
            >
              <div className="flex items-start gap-2.5">
                <Icon className="mt-0.5 h-4 w-4 shrink-0" />
                <div className="min-w-0 flex-1">
                  <div className="text-xs font-semibold">{m.title}</div>
                  {m.description && (
                    <div className="mt-0.5 text-[11px] opacity-80">{m.description}</div>
                  )}
                </div>
                <button
                  type="button"
                  onClick={() => dismiss(m.id)}
                  className="shrink-0 rounded p-0.5 opacity-60 transition-opacity hover:opacity-100"
                  aria-label="dismiss"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>
            </motion.div>
          )
        })}
      </AnimatePresence>
    </div>
  )
}
