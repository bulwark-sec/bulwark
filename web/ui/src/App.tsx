import { useEffect, type ComponentType } from 'react'
import { motion, AnimatePresence } from 'framer-motion'
import { useQuery } from '@tanstack/react-query'
import {
  Activity,
  BarChart3,
  FolderOpen,
  KeyRound,
  Moon,
  PanelRight,
  PenSquare,
  Share2,
  Sun,
  Target,
  Workflow,
} from 'lucide-react'
import {
  NavLink,
  Route,
  Routes,
  Navigate,
  useLocation,
} from 'react-router-dom'

import { apiGet } from '@/lib/api'
import { cn } from '@/lib/cn'
import { useUiStore, tabIdForLocation, buildTabForLocation } from '@/lib/store'
import { Pill, type PillTone } from '@/components/ui/Pill'
import { ToastViewport } from '@/components/ui/Toast'
import { CommandPalette } from '@/components/CommandPalette'
import { TabsBar } from '@/components/TabsBar'
import { InspectorPanel } from '@/components/InspectorPanel'

import ConfigPage from '@/routes/Config'
import RunPage from '@/routes/Run'
import FlowPage from '@/routes/Flow'
import BoardPage from '@/routes/Board'
import GraphPage from '@/routes/Graph'
import VaultPage from '@/routes/Vault'
import BenchPage from '@/routes/Bench'
import SettingsPage from '@/routes/Settings'

// The sidebar is organised around the operator's journey:
//   Setup → Run  ·  Findings (the results: vault + the three views)  ·  Settings
// Bench (evaluation harness) and Settings (keys) are config-grade, pinned to
// the bottom so the primary spine reads top-down without competing for it.
type NavItemDef = {
  to: string
  label: string
  icon: ComponentType<{ className?: string }>
  hint: string
}

// Stage 1 — set up an engagement, then watch it run.
const NAV_PRIMARY: readonly NavItemDef[] = [
  { to: '/config', label: 'Setup', icon: Target,   hint: 'Define the engagement' },
  { to: '/run',    label: 'Run',   icon: Activity, hint: 'Live run' },
]

// Stage 2 — read what was found: the vault + the three ways to view it.
const NAV_FINDINGS: readonly NavItemDef[] = [
  { to: '/vault', label: 'Findings', icon: FolderOpen, hint: 'Findings & vault' },
  { to: '/flow',  label: 'Flow',     icon: Workflow,   hint: 'Real data flow' },
  { to: '/graph', label: 'Graph',    icon: Share2,     hint: 'Attack graph' },
  { to: '/board', label: 'Board',    icon: PenSquare,  hint: 'Whiteboard canvas' },
]

// Config-grade, pinned bottom.
const NAV_BOTTOM: readonly NavItemDef[] = [
  { to: '/bench',    label: 'Bench',    icon: BarChart3, hint: 'Benchmark results' },
  { to: '/settings', label: 'Settings', icon: KeyRound,  hint: 'API keys' },
]

type EngagementStatus = {
  id: string
  state: 'starting' | 'ready' | 'running' | 'done' | 'failed'
}

function useGlobalEngagementStatus(engagementId: string | null) {
  return useQuery({
    queryKey: ['global-engagement-status', engagementId],
    queryFn: () =>
      apiGet<EngagementStatus>(`/api/engagements/${engagementId}/status`),
    enabled: !!engagementId,
    refetchInterval: (q) => {
      const s = q.state.data?.state
      return s === 'done' || s === 'failed' ? false : 4000
    },
  })
}

/**
 * Bulwark mark — the real brand mark (assets/logos): a solid block with a
 * shield/escutcheon cut out of it. Rendered inline in currentColor with the
 * shield punched via the even-odd rule, so the shield shows the background
 * and the whole mark flips cleanly with the theme. No raster, no glow.
 */
function BulwarkMark({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 100 100"
      className={className}
      role="img"
      aria-label="BULWARK"
      style={{ color: 'var(--color-fg)' }}
    >
      <path
        fillRule="evenodd"
        clipRule="evenodd"
        d="M8 8H92V92H8V8ZM24 20H76V56L50 80L24 56V20Z"
        fill="currentColor"
      />
    </svg>
  )
}

function NavItem({ item }: { item: NavItemDef }) {
  return (
    <NavLink
      to={item.to}
      title={`${item.label} — ${item.hint}`}
      aria-label={item.label}
      className={({ isActive }) =>
        cn(
          // Linear-style: icon + label, full row, padding 8px 12px
          'group relative flex h-8 w-full items-center gap-2.5 rounded-md px-2.5 text-[13px] transition-colors',
          isActive
            // Active = translucent accent surface + accent text + left bar
            ? 'bg-[var(--color-accent-soft)] text-[var(--color-accent)]'
            : 'text-[var(--color-muted)] hover:bg-[var(--color-panel-2)] hover:text-[var(--color-fg)]',
        )
      }
    >
      {({ isActive }) => (
        <>
          <item.icon
            className={cn(
              'h-4 w-4 shrink-0',
              isActive && 'text-[var(--color-accent)]',
            )}
          />
          <span className="truncate">{item.label}</span>
          {isActive && (
            <span
              aria-hidden
              className="absolute left-0 top-1/2 h-4 w-0.5 -translate-y-1/2 rounded-r-full bg-[var(--color-accent)]"
            />
          )}
        </>
      )}
    </NavLink>
  )
}

function NavSectionLabel({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="px-2.5 pb-1 pt-3 text-[10px] font-semibold uppercase tracking-[0.08em] text-[var(--color-muted)]">
      {children}
    </h3>
  )
}

function NavDivider() {
  return <span aria-hidden className="my-1 h-px w-full bg-[var(--color-border)]" />
}

function Sidebar() {
  const openPalette = useUiStore((s) => s.openPalette)
  return (
    <aside
      className="flex shrink-0 flex-col border-r border-[var(--glass-border)] bg-[var(--color-panel)] py-2 backdrop-blur-xl backdrop-saturate-180"
      style={{ width: 'var(--sidebar-width)' }}
    >
      {/* Brand row — mark + wordmark, Linear style */}
      <NavLink
        to="/config"
        aria-label="BULWARK · Setup"
        className="mx-2 mb-2 flex h-9 items-center gap-2 rounded-md px-2 hover:bg-[var(--color-panel-2)]"
      >
        <BulwarkMark className="h-6 w-6 shrink-0" />
        <span className="text-[13px] font-semibold tracking-tight text-[var(--color-fg)]">
          BULWARK
        </span>
        <span
          className="ml-auto rounded bg-[var(--color-panel-2)] px-1 py-px font-mono text-[9px] text-[var(--color-muted)]"
          aria-label="version"
        >
          v5.25
        </span>
      </NavLink>

      {/* Cmd+K launcher — primary affordance */}
      <button
        type="button"
        onClick={openPalette}
        aria-label="Open command palette"
        title="Command palette · ⌘K"
        className="mx-2 mb-3 flex h-8 items-center gap-2 rounded-md border border-dashed border-[var(--color-border-strong)] bg-[var(--color-panel-2)] px-2.5 text-[12px] text-[var(--color-muted)] transition-colors hover:border-[var(--color-accent)] hover:text-[var(--color-fg)]"
      >
        <SearchIcon className="h-3.5 w-3.5" />
        <span className="flex-1 text-left">Search or run…</span>
        <kbd className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-1 py-px font-mono text-[10px] text-[var(--color-muted)]">
          ⌘K
        </kbd>
      </button>

      {/* Primary nav — Setup + Run */}
      <nav className="flex flex-1 flex-col gap-0.5 overflow-y-auto px-2">
        <NavSectionLabel>Engage</NavSectionLabel>
        {NAV_PRIMARY.map((item) => (
          <NavItem key={item.to} item={item} />
        ))}

        <NavDivider />

        <NavSectionLabel>Findings</NavSectionLabel>
        {NAV_FINDINGS.map((item) => (
          <NavItem key={item.to} item={item} />
        ))}

        <span className="flex-1" aria-hidden />

        <NavDivider />
        <NavSectionLabel>Config</NavSectionLabel>
        {NAV_BOTTOM.map((item) => (
          <NavItem key={item.to} item={item} />
        ))}
      </nav>

      {/* Footer — engagement status + theme toggle */}
      <SidebarFooter />
    </aside>
  )
}

function SearchIcon({ className }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 16 16"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      className={className}
    >
      <circle cx="7" cy="7" r="4.5" />
      <path d="M10.5 10.5L14 14" strokeLinecap="round" />
    </svg>
  )
}

function SidebarFooter() {
  const engagementId = useUiStore((s) => s.engagementId)
  const statusQ = useGlobalEngagementStatus(engagementId)
  const state = statusQ.data?.state
  return (
    <div className="mx-2 mt-2 rounded-md border border-[var(--glass-border)] bg-[var(--color-panel-2)] p-2">
      {engagementId ? (
        <>
          <div className="flex items-center gap-1.5">
            <span
              className={cn(
                'h-1.5 w-1.5 rounded-full',
                state === 'running' && 'bg-[var(--color-success)]',
                state === 'ready' && 'bg-[var(--color-warning)]',
                state === 'starting' && 'bg-[var(--color-info)]',
                state === 'done' && 'bg-[var(--color-muted)]',
                state === 'failed' && 'bg-[var(--color-danger)]',
              )}
            />
            <span className="font-mono text-[10px] text-[var(--color-fg)]">
              {engagementId.slice(0, 10)}
            </span>
          </div>
          <div className="mt-0.5 text-[10px] uppercase tracking-wide text-[var(--color-muted)]">
            {state ?? 'pending'}
          </div>
        </>
      ) : (
        <>
          <div className="text-[10px] font-semibold uppercase tracking-wide text-[var(--color-muted)]">
            No engagement
          </div>
          <NavLink
            to="/config"
            className="mt-1 block text-[11px] text-[var(--color-accent)] hover:underline"
          >
            Start one →
          </NavLink>
        </>
      )}
    </div>
  )
}

function TopBar() {
  const engagementId = useUiStore((s) => s.engagementId)
  const openPalette = useUiStore((s) => s.openPalette)
  const statusQ = useGlobalEngagementStatus(engagementId)
  const state = statusQ.data?.state
  return (
    // Glass top bar — translucent with backdrop blur over the body gradient.
    <div
      className="relative flex shrink-0 items-center justify-between border-b border-[var(--glass-border)] bg-[var(--color-panel)] px-5 backdrop-blur-xl backdrop-saturate-180"
      style={{ height: 'var(--topbar-height)' }}
    >
      {/* Subtle top highlight to read as glass lit from above */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent"
      />
      <button
        type="button"
        onClick={openPalette}
        title="Command palette · ⌘K"
        className="flex items-center gap-2 rounded-md border border-[var(--color-border)] bg-[var(--color-panel-2)] px-2.5 py-1 text-[12px] text-[var(--color-muted)] transition-colors hover:border-[var(--color-accent)] hover:text-[var(--color-fg)]"
      >
        <SearchIcon className="h-3.5 w-3.5" />
        <span>Search or run command</span>
        <kbd className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-1 py-px font-mono text-[10px]">⌘K</kbd>
      </button>
      <div className="flex items-center gap-3">
        {engagementId ? (
          <>
            <span className="rounded-md bg-[var(--color-panel-2)] px-2 py-0.5 font-mono text-[11px] text-[var(--color-fg)]">
              {engagementId.slice(0, 12)}
            </span>
            {state && <EngagementStatePill state={state} />}
          </>
        ) : (
          <span className="text-[11px] text-[var(--color-muted)]">No active engagement</span>
        )}
        <InspectorToggle />
        <ThemeToggle />
      </div>
    </div>
  )
}

function InspectorToggle() {
  const inspectorOpen = useUiStore((s) => s.inspectorOpen)
  const toggleInspector = useUiStore((s) => s.toggleInspector)
  return (
    <button
      type="button"
      onClick={toggleInspector}
      aria-label={inspectorOpen ? 'Close inspector' : 'Open inspector'}
      aria-pressed={inspectorOpen}
      title={`${inspectorOpen ? 'Close' : 'Open'} inspector · ⌘I`}
      className={cn(
        'flex h-7 w-7 items-center justify-center rounded border bg-[var(--color-bg)] transition-colors',
        inspectorOpen
          ? 'border-[var(--color-accent)] text-[var(--color-accent)]'
          : 'border-[var(--color-border)] text-[var(--color-muted)] hover:border-[var(--color-accent)]/60 hover:text-[var(--color-accent)]',
      )}
    >
      <PanelRight className="h-3.5 w-3.5" />
    </button>
  )
}

function ThemeToggle() {
  const theme = useUiStore((s) => s.theme)
  const toggleTheme = useUiStore((s) => s.toggleTheme)
  const isDark = theme === 'dark'
  return (
    <button
      type="button"
      onClick={toggleTheme}
      aria-label={`Switch to ${isDark ? 'light' : 'dark'} theme`}
      title={`Switch to ${isDark ? 'light' : 'dark'} theme`}
      className="group flex h-7 w-7 items-center justify-center rounded border border-[var(--color-border)] bg-[var(--color-bg)] text-[var(--color-muted)] transition-colors hover:border-[var(--color-accent)]/60 hover:text-[var(--color-accent)]"
    >
      <AnimatePresence mode="wait" initial={false}>
        <motion.span
          key={theme}
          initial={{ opacity: 0, rotate: -90, scale: 0.7 }}
          animate={{ opacity: 1, rotate: 0, scale: 1 }}
          exit={{ opacity: 0, rotate: 90, scale: 0.7 }}
          transition={{ duration: 0.18, ease: 'easeOut' }}
          className="flex"
        >
          {isDark ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
        </motion.span>
      </AnimatePresence>
    </button>
  )
}

function EngagementStatePill({ state }: { state: EngagementStatus['state'] }) {
  const tone: PillTone =
    state === 'running'  ? 'success'
  : state === 'ready'    ? 'warning'
  : state === 'starting' ? 'info'
  : state === 'done'     ? 'info'
  : state === 'failed'   ? 'danger'
  :                        'neutral'
  // No pulse — the colour is the signal. Apple HIG style.
  return <Pill tone={tone} dot>{state}</Pill>
}

function AnimatedRoutes() {
  // No AnimatePresence wrapper: mode="wait" forced the OLD route to
  // fully unmount + re-render before the NEW route mounted, doubling
  // the work on every nav. The pages already have their own intro
  // animations (motion.div with initial/animate) so we keep the
  // visual feel without the page-level crossfade tax.
  const location = useLocation()
  return (
    <div className="h-full">
      <Routes location={location}>
        <Route path="/" element={<Navigate to="/config" replace />} />
        <Route path="/config" element={<ConfigPage />} />
        <Route path="/run" element={<RunPage />} />
        <Route path="/flow" element={<FlowPage />} />
        <Route path="/graph" element={<GraphPage />} />
        <Route path="/board" element={<BoardPage />} />
        <Route path="/vault" element={<VaultPage />} />
        <Route path="/bench" element={<BenchPage />} />
        <Route path="/settings" element={<SettingsPage />} />
      </Routes>
    </div>
  )
}

/**
 * Keep the workspace tab strip in sync with the URL.
 *
 * The URL is the source of truth — every nav (sidebar click, palette,
 * vault tree click, browser back/forward) calls navigate(), which
 * updates location, which fires this effect. If a tab already exists
 * for the new URL we just focus it; otherwise we synthesise one.
 *
 * Reading tabs via useUiStore.getState() (not as a hook dep) is
 * deliberate: re-running this effect every time the tabs array changes
 * would loop with openTab, which itself mutates the array.
 */
function useSyncTabsWithRouter() {
  const location = useLocation()
  const openTab = useUiStore((s) => s.openTab)
  const setActiveTabId = useUiStore((s) => s.setActiveTabId)

  useEffect(() => {
    const id = tabIdForLocation(location.pathname, location.search)
    if (!id) return
    const existing = useUiStore.getState().tabs.find((t) => t.id === id)
    if (existing) {
      setActiveTabId(id)
      return
    }
    const fresh = buildTabForLocation(location.pathname, location.search)
    if (fresh) openTab(fresh)
  }, [location.pathname, location.search, openTab, setActiveTabId])
}

function App() {
  // Reflect the active theme on <html data-theme="..."> at mount, then
  // keep it in sync as the operator toggles. CSS variables flip the
  // moment the attribute changes (no class-by-class refactor needed).
  const theme = useUiStore((s) => s.theme)
  const togglePalette = useUiStore((s) => s.togglePalette)
  const closePalette = useUiStore((s) => s.closePalette)
  const toggleInspector = useUiStore((s) => s.toggleInspector)

  useEffect(() => {
    document.documentElement.dataset.theme = theme
  }, [theme])

  // Global keyboard shortcuts:
  //   ⌘K / Ctrl+K → toggle command palette
  //   ⌘I / Ctrl+I → toggle inspector dock
  // Both win over local hotkeys, Linear/Raycast convention.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (!(e.metaKey || e.ctrlKey)) return
      const key = e.key.toLowerCase()
      if (key === 'k') {
        e.preventDefault()
        togglePalette()
      } else if (key === 'i') {
        e.preventDefault()
        toggleInspector()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [togglePalette, toggleInspector])

  // Close palette on route change (mirrors Linear's behavior).
  const location = useLocation()
  useEffect(() => { closePalette() }, [location.pathname, closePalette])

  useSyncTabsWithRouter()

  return (
    <div className="flex h-screen">
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden">
        <TabsBar />
        <TopBar />
        <main className="flex-1 overflow-auto p-6">
          <AnimatedRoutes />
        </main>
      </div>
      <InspectorPanel />
      <ToastViewport />
      <CommandPalette />
    </div>
  )
}

export default App
