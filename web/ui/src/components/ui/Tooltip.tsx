import { useState, type ReactNode } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { HelpCircle } from 'lucide-react'

import { cn } from '@/lib/cn'

/**
 * Hover/focus tooltip. CSS-only on touch would be lossy → we drive it from
 * React state so it works equally on click for keyboard / mobile.
 */
export function Tooltip({
  content, children, className,
}: {
  content: ReactNode
  children: ReactNode
  className?: string
}) {
  const [open, setOpen] = useState(false)
  return (
    <span
      className={cn('relative inline-flex', className)}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
      onFocus={() => setOpen(true)}
      onBlur={() => setOpen(false)}
    >
      {children}
      <AnimatePresence>
        {open && (
          <motion.span
            initial={{ opacity: 0, y: 2 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: 2 }}
            transition={{ duration: 0.12 }}
            className="pointer-events-none absolute left-1/2 top-full z-30 mt-1 -translate-x-1/2 whitespace-nowrap rounded border border-[var(--color-border)] bg-[var(--color-bg)] px-2 py-1 text-[10px] text-[var(--color-fg)] shadow-lg"
          >
            {content}
          </motion.span>
        )}
      </AnimatePresence>
    </span>
  )
}

/** Inline `?` icon you click for help text on a form field. */
export function HelpIcon({ content }: { content: ReactNode }) {
  return (
    <Tooltip content={content}>
      <HelpCircle className="h-3 w-3 cursor-help text-[var(--color-muted)] transition-colors hover:text-[var(--color-fg)]" />
    </Tooltip>
  )
}
