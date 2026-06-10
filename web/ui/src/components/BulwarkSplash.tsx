/**
 * Splash screen used by BootGate while the sidecar boots, and as the
 * failure surface if it never does. Kept dead-simple — just the brand
 * mark, a status line and an optional retry button.
 */

export function BulwarkSplash({
  title,
  subtitle,
  showRetry,
  onRetry,
}: {
  title: string
  subtitle: string
  showRetry?: boolean
  onRetry?: () => void
}) {
  return (
    <div className="flex h-screen items-center justify-center bg-[var(--color-bg)]">
      <div className="flex max-w-[360px] flex-col items-center gap-4 px-6 text-center">
        <img
          src="/bulwark-mark.png"
          alt="BULWARK"
          className="h-16 w-16 object-contain opacity-90"
        />
        <div>
          <div className="text-[15px] font-semibold text-[var(--color-fg)]">{title}</div>
          <div className="mt-1 text-[12px] text-[var(--color-muted)]">{subtitle}</div>
        </div>
        {showRetry && onRetry && (
          <button
            type="button"
            onClick={onRetry}
            className="rounded-md border border-[var(--color-border)] bg-[var(--color-panel)] px-3 py-1.5 text-[12px] text-[var(--color-fg)] hover:border-[var(--color-accent)] hover:text-[var(--color-accent)]"
          >
            Retry
          </button>
        )}
      </div>
    </div>
  )
}
