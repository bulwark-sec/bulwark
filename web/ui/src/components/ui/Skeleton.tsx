import type { CSSProperties } from 'react'

import { cn } from '@/lib/cn'

/** Animated placeholder for content that's loading. Compose freely. */
export function Skeleton({ className, style }: { className?: string; style?: CSSProperties }) {
  return (
    <div
      style={style}
      className={cn(
        'relative overflow-hidden rounded bg-[var(--color-border)]/60',
        'before:absolute before:inset-0 before:-translate-x-full',
        "before:bg-gradient-to-r before:from-transparent before:via-white/[0.04] before:to-transparent",
        'before:animate-[shimmer_1.4s_ease-in-out_infinite]',
        className,
      )}
    />
  )
}

/** Pre-built skeleton for tabular rows. */
export function SkeletonRow({ widths = ['40%', '20%', '15%', '25%'] }: { widths?: string[] }) {
  return (
    <div className="flex items-center gap-3 py-2">
      {widths.map((w, i) => (
        <Skeleton key={i} className="h-3.5" style={{ width: w }} />
      ))}
    </div>
  )
}
