import type { HTMLAttributes, ReactNode } from 'react'
import { motion } from 'framer-motion'

import { cn } from '@/lib/cn'

type Props = HTMLAttributes<HTMLDivElement> & {
  /** Adds a subtle violet accent ring to mark the focal point — used sparingly. */
  accent?: boolean
  /** Inherit hover lift — for interactive cards (links, buttons). */
  interactive?: boolean
}

/**
 * Card — flat surface, hairline border, no glass/shadow. Notion/Stripe
 * style. Padding is generous (24px) on an 8pt grid so cards breathe.
 */
export function Card({
  accent,
  interactive,
  className,
  children,
  ...rest
}: Props) {
  return (
    <div
      className={cn(
        // .surface carries the panel + border + layered shadow.
        // accent → .surface-live which adds the violet ring + glow
        // ("live" indicator, only on the focal item).
        accent ? 'surface-live p-6' : 'surface p-6',
        interactive &&
          'cursor-pointer transition-[border-color,box-shadow] duration-200 hover:border-[var(--color-border-strong)] hover:shadow-[var(--shadow-hero)]',
        className,
      )}
      {...rest}
    >
      {children}
    </div>
  )
}

/** Animated container — fades+slides in on mount. Compose with <Card> kids. */
export function CardGrid({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <motion.div
      initial={{ opacity: 0, y: 4 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.2, ease: 'easeOut' }}
      className={cn('grid gap-4', className)}
    >
      {children}
    </motion.div>
  )
}

/** Small section heading inside a Card. */
export function CardTitle({ children, className, icon }: {
  children: ReactNode; className?: string; icon?: ReactNode
}) {
  return (
    <div
      className={cn(
        'mb-3 flex items-center gap-2 text-[11px] font-medium uppercase tracking-[0.08em] text-[var(--color-muted)]',
        className,
      )}
    >
      {icon && <span className="text-[var(--color-muted)]">{icon}</span>}
      {children}
    </div>
  )
}
