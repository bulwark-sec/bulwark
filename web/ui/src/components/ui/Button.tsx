import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from 'react'
import { motion } from 'framer-motion'
import { Loader2 } from 'lucide-react'

import { cn } from '@/lib/cn'

type Variant = 'primary' | 'secondary' | 'ghost' | 'danger'
type Size = 'sm' | 'md' | 'lg'

type Props = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: Variant
  size?: Size
  loading?: boolean
  leftIcon?: ReactNode
  rightIcon?: ReactNode
}

const VARIANTS: Record<Variant, string> = {
  // Liquid-Glass language: the primary floats on a soft drop with a glossy
  // sheen; the secondary is a translucent glass pane. (.btn-* live in index.css)
  primary:
    'btn-primary-lux text-[var(--color-on-accent)] ' +
    'hover:brightness-105 active:scale-[0.98]',
  secondary:
    'btn-glass text-[var(--color-fg)] active:scale-[0.98]',
  ghost:
    'text-[var(--color-muted)] hover:bg-[var(--color-border)] hover:text-[var(--color-fg)]',
  danger:
    'border border-red-600/70 bg-red-500/10 text-red-700 hover:bg-red-500/20 ' +
    'dark:border-red-800 dark:bg-red-950/40 dark:text-red-200 dark:hover:bg-red-950/60',
}

const SIZES: Record<Size, string> = {
  sm: 'px-3 py-1.5 text-xs',
  md: 'px-4 py-2 text-sm',
  lg: 'px-5 py-3 text-base',
}

export const Button = forwardRef<HTMLButtonElement, Props>(function Button(
  {
    variant = 'primary',
    size = 'md',
    loading = false,
    leftIcon,
    rightIcon,
    children,
    className,
    disabled,
    ...rest
  },
  ref,
) {
  return (
    <motion.button
      ref={ref}
      whileTap={disabled || loading ? undefined : { scale: 0.97 }}
      disabled={disabled || loading}
      className={cn(
        'inline-flex items-center justify-center gap-2 rounded-[10px] font-semibold',
        'transition-[background-color,border-color,box-shadow,color] duration-150',
        'disabled:cursor-not-allowed disabled:opacity-50 disabled:active:scale-100',
        'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--color-accent)]',
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...(rest as Parameters<typeof motion.button>[0])}
    >
      {loading ? (
        <Loader2 className="h-4 w-4 animate-spin" />
      ) : (
        leftIcon
      )}
      {children}
      {!loading && rightIcon}
    </motion.button>
  )
})
