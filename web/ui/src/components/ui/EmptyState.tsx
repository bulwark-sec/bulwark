import type { ReactNode } from 'react'
import { motion } from 'framer-motion'

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: ReactNode
  title: string
  description?: ReactNode
  action?: ReactNode
}) {
  return (
    // Full-height wrapper so a page-level empty state sits in the vertical
    // centre of <main> instead of clinging to the top third. The dashed
    // card stays content-sized and centred inside it.
    <motion.div
      initial={{ opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3 }}
      className="flex h-full min-h-[420px] items-center justify-center"
    >
      <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed border-[var(--color-border)] bg-[var(--color-panel)]/40 px-10 py-12 text-center">
        {icon && (
          <div className="text-[var(--color-muted)]">
            {icon}
          </div>
        )}
        <div>
          <div className="text-sm font-semibold text-[var(--color-fg)]">{title}</div>
          {description && (
            <div className="mt-1 max-w-sm text-xs text-[var(--color-muted)]">
              {description}
            </div>
          )}
        </div>
        {action}
      </div>
    </motion.div>
  )
}
