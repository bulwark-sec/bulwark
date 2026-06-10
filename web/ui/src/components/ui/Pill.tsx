import type { ReactNode } from 'react'

import { cn } from '@/lib/cn'

export type PillTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'

// Notion-style soft pastel pills: very low-saturation fill + clear
// text + no ring. Calm at a glance, the tone carries the meaning.
const TONE: Record<PillTone, string> = {
  neutral: 'bg-[var(--color-panel-2)] text-[var(--color-muted)]',
  success: 'bg-emerald-500/10 text-emerald-700 dark:bg-emerald-400/15 dark:text-emerald-300',
  warning: 'bg-amber-500/10 text-amber-700 dark:bg-amber-400/15 dark:text-amber-300',
  danger:  'bg-red-500/10 text-red-700 dark:bg-red-400/15 dark:text-red-300',
  info:    'bg-sky-500/10 text-sky-700 dark:bg-sky-400/15 dark:text-sky-300',
}

export function Pill({
  children,
  tone = 'neutral',
  // `pulse` stays in the props type for backwards-compat but is
  // intentionally ignored (v4.7 dropped attention-stealing pulses —
  // colour alone signals state), so we don't destructure it.
  dot = false,
  className,
}: {
  children: ReactNode
  tone?: PillTone
  pulse?: boolean
  /** Show a live status dot before the label. */
  dot?: boolean
  className?: string
}) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5',
        'text-[10px] font-medium uppercase tracking-[0.10em]',
        TONE[tone],
        className,
      )}
    >
      {dot && <span className="h-1.5 w-1.5 rounded-full bg-current" />}
      {children}
    </span>
  )
}
