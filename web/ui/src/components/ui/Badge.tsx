/* eslint-disable react-refresh/only-export-components --
   this module intentionally co-locates the Badge components with their
   severity/cvss helpers (bandFromCvss, SeverityBadge). The rule only
   guards Vite fast-refresh granularity, not correctness. */
import type { ReactNode } from 'react'

import { cn } from '@/lib/cn'

type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
type Difficulty = 'Easy' | 'Medium' | 'Hard' | 'Insane'
type Tone =
  | 'neutral'
  | 'accent'
  | 'success'
  | 'warning'
  | 'danger'
  | 'info'

// Text tones: 700 on light / 300 on dark. Same translucent ring +
// background works in both because the alpha modulates against the
// canvas color, not a hardcoded one.
const TONE_COLORS: Record<Tone, string> = {
  neutral: 'bg-[var(--color-border)] text-[var(--color-fg)]',
  accent:  'bg-[var(--color-accent)]/15 text-[var(--color-accent)] ring-1 ring-inset ring-[var(--color-accent)]/30',
  success: 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 ring-1 ring-inset ring-emerald-500/30',
  warning: 'bg-amber-500/15 text-amber-700 dark:text-amber-300 ring-1 ring-inset ring-amber-500/30',
  danger:  'bg-red-500/15 text-red-700 dark:text-red-300 ring-1 ring-inset ring-red-500/30',
  info:    'bg-sky-500/15 text-sky-700 dark:text-sky-300 ring-1 ring-inset ring-sky-500/30',
}

export function Badge({
  children, tone = 'neutral', className,
}: { children: ReactNode; tone?: Tone; className?: string }) {
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider',
        TONE_COLORS[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

const SEVERITY_TONE: Record<Severity, Tone> = {
  critical: 'danger',
  high:     'danger',
  medium:   'warning',
  low:      'info',
  info:     'neutral',
}

export function SeverityBadge({ cvss }: { cvss: number }) {
  const sev = bandFromCvss(cvss)
  return (
    <Badge tone={SEVERITY_TONE[sev]}>
      {sev} · {cvss.toFixed(1)}
    </Badge>
  )
}

export function bandFromCvss(cvss: number): Severity {
  if (cvss >= 9.0) return 'critical'
  if (cvss >= 7.0) return 'high'
  if (cvss >= 4.0) return 'medium'
  if (cvss > 0.0) return 'low'
  return 'info'
}

const DIFFICULTY_TONE: Record<Difficulty, Tone> = {
  Easy:   'success',
  Medium: 'warning',
  Hard:   'danger',
  Insane: 'danger',
}

export function DifficultyBadge({ value }: { value: string }) {
  // HTB difficulty values are casing-sensitive but tolerate variants.
  const normalized = (value || '').trim()
  const key = (['Easy', 'Medium', 'Hard', 'Insane'].find(
    (d) => d.toLowerCase() === normalized.toLowerCase(),
  ) ?? normalized) as Difficulty
  const tone = DIFFICULTY_TONE[key] ?? 'neutral'
  return <Badge tone={tone}>{key || 'unknown'}</Badge>
}
