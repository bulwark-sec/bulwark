// Global UI state shared across pages. Keep it small — per-page state
// belongs in component useState. Only put things here that survive
// route changes (current engagement id, live event buffer, etc.).
//
// engagementId is persisted to localStorage so a page reload keeps the
// /run page pointed at the same engagement. events are NOT persisted —
// they only buffer live WS messages while the tab is open.

import { create } from 'zustand'

import type { BulwarkEventFields } from '@/lib/events'

// Hard cap on the live events buffer. A multi-hour engagement can
// produce thousands of events; without a cap, every append O(n)-clones
// the array, every consumer re-runs useMemo over all of it, and Flow's
// derive() walks the whole stream — the UI grinds at ~5k events.
// 2000 covers ~67 steps × 30 events each, comfortably above any human
// session, while keeping the heaviest selector cheap.
const EVENTS_CAP = 2000

export type EventRecord = BulwarkEventFields & {
  type: string
  // Monotonic id assigned at append time. Consumers MUST use this as a
  // React key (not the array index) — when clearEvents or filter-changes
  // re-shuffle the array, index-based keys collide and break
  // AnimatePresence enter/exit animations.
  _id: number
  [key: string]: unknown
}

/**
 * True for events that mutate the vault on disk (a note written / updated
 * during a live run). The /vault page watches these to invalidate its
 * tree + file queries so findings appear without a manual refresh.
 */
export function isVaultMutationEvent(e: EventRecord): boolean {
  return e.type === 'vault.note_written'
}

export type Theme = 'dark' | 'light'

// Workspace tabs — browser-style strip above the TopBar. Each tab is a
// pointer to a route (sidebar nav) or a specific vault file. Tabs are
// persisted across reloads so an operator can leave 5 findings open and
// pick up where they left off. The active tab id is derived from the
// URL at runtime by useSyncTabsWithRouter; persisting it just provides
// a sane fallback when no URL matches.
export type WorkspaceTab = {
  id: string
  kind: 'route' | 'vault'
  path: string
  label: string
  /** lucide icon component name — kept as a string so we can serialize. */
  icon: string
  closeable: boolean
}

/**
 * The "currently inspected" item. Routes set this when the operator
 * clicks something interesting; the InspectorPanel renders the
 * matching detail view. Not persisted — selection is ephemeral.
 */
export type FocusedItem =
  | { kind: 'event'; data: EventRecord }
  | { kind: 'vault-file'; data: { engagement: string; rel: string } }
  | null

const INSPECTOR_WIDTH_MIN = 280
const INSPECTOR_WIDTH_MAX = 720
const INSPECTOR_WIDTH_DEFAULT = 380

type UiState = {
  engagementId: string | null
  events: EventRecord[]
  theme: Theme
  /** Command palette open/closed (Cmd+K opens it). */
  paletteOpen: boolean
  tabs: WorkspaceTab[]
  activeTabId: string | null
  /** Right-side dock: closed by default, persisted across reloads. */
  inspectorOpen: boolean
  inspectorWidth: number
  focusedItem: FocusedItem
  setEngagementId: (id: string | null) => void
  // Caller passes a raw payload; the store stamps a monotonic _id.
  appendEvent: (event: { type: string; [key: string]: unknown }) => void
  clearEvents: () => void
  setTheme: (theme: Theme) => void
  toggleTheme: () => void
  openPalette: () => void
  closePalette: () => void
  togglePalette: () => void
  /** Add the tab if not already present, then focus it. */
  openTab: (tab: WorkspaceTab) => void
  /** Remove a tab and refocus the neighbour. Pinned tabs are ignored. */
  closeTab: (id: string) => void
  setActiveTabId: (id: string | null) => void
  /** Replace the tabs array (framer-motion Reorder hands us the new order). */
  reorderTabs: (next: WorkspaceTab[]) => void
  openInspector: () => void
  closeInspector: () => void
  toggleInspector: () => void
  /** Set the dock width — clamped to [280, 720] px. */
  setInspectorWidth: (px: number) => void
  setFocusedItem: (item: FocusedItem) => void
}

const ENGAGEMENT_ID_KEY = 'hellhound.engagementId'
const THEME_KEY = 'hellhound.theme'
const TABS_KEY = 'hellhound.tabs'
const ACTIVE_TAB_KEY = 'hellhound.activeTabId'
const INSPECTOR_OPEN_KEY = 'hellhound.inspectorOpen'
const INSPECTOR_WIDTH_KEY = 'hellhound.inspectorWidth'

function loadEngagementId(): string | null {
  if (typeof window === 'undefined') return null
  return window.localStorage.getItem(ENGAGEMENT_ID_KEY)
}

function persistEngagementId(id: string | null): void {
  if (typeof window === 'undefined') return
  if (id === null) {
    window.localStorage.removeItem(ENGAGEMENT_ID_KEY)
  } else {
    window.localStorage.setItem(ENGAGEMENT_ID_KEY, id)
  }
}

function loadTheme(): Theme {
  if (typeof window === 'undefined') return 'dark'
  const saved = window.localStorage.getItem(THEME_KEY)
  if (saved === 'light' || saved === 'dark') return saved
  // Respect the OS preference on first visit. Falls back to dark when the
  // media query is unsupported (e.g. tests in jsdom).
  if (window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches) {
    return 'light'
  }
  return 'dark'
}

function persistTheme(theme: Theme): void {
  if (typeof window === 'undefined') return
  window.localStorage.setItem(THEME_KEY, theme)
  // Sync the DOM so CSS variables flip immediately. App.tsx's useEffect
  // does the same on mount; this handles every subsequent change.
  document.documentElement.dataset.theme = theme
}

function loadTabs(): WorkspaceTab[] {
  if (typeof window === 'undefined') return []
  try {
    const raw = window.localStorage.getItem(TABS_KEY)
    if (!raw) return []
    const parsed: unknown = JSON.parse(raw)
    if (!Array.isArray(parsed)) return []
    return parsed.filter((t): t is WorkspaceTab => isWorkspaceTab(t))
  } catch {
    return []
  }
}

function isWorkspaceTab(t: unknown): t is WorkspaceTab {
  if (!t || typeof t !== 'object') return false
  const r = t as Record<string, unknown>
  return typeof r.id === 'string'
    && (r.kind === 'route' || r.kind === 'vault')
    && typeof r.path === 'string'
    && typeof r.label === 'string'
    && typeof r.icon === 'string'
    && typeof r.closeable === 'boolean'
}

function persistTabs(tabs: WorkspaceTab[]): void {
  if (typeof window === 'undefined') return
  window.localStorage.setItem(TABS_KEY, JSON.stringify(tabs))
}

function loadActiveTabId(): string | null {
  if (typeof window === 'undefined') return null
  return window.localStorage.getItem(ACTIVE_TAB_KEY)
}

function persistActiveTabId(id: string | null): void {
  if (typeof window === 'undefined') return
  if (id === null) window.localStorage.removeItem(ACTIVE_TAB_KEY)
  else window.localStorage.setItem(ACTIVE_TAB_KEY, id)
}

function loadInspectorOpen(): boolean {
  if (typeof window === 'undefined') return false
  return window.localStorage.getItem(INSPECTOR_OPEN_KEY) === '1'
}

function persistInspectorOpen(open: boolean): void {
  if (typeof window === 'undefined') return
  window.localStorage.setItem(INSPECTOR_OPEN_KEY, open ? '1' : '0')
}

function loadInspectorWidth(): number {
  if (typeof window === 'undefined') return INSPECTOR_WIDTH_DEFAULT
  const raw = window.localStorage.getItem(INSPECTOR_WIDTH_KEY)
  if (!raw) return INSPECTOR_WIDTH_DEFAULT
  const n = Number(raw)
  if (!Number.isFinite(n)) return INSPECTOR_WIDTH_DEFAULT
  return clampInspectorWidth(n)
}

function persistInspectorWidth(px: number): void {
  if (typeof window === 'undefined') return
  window.localStorage.setItem(INSPECTOR_WIDTH_KEY, String(px))
}

function clampInspectorWidth(px: number): number {
  if (px < INSPECTOR_WIDTH_MIN) return INSPECTOR_WIDTH_MIN
  if (px > INSPECTOR_WIDTH_MAX) return INSPECTOR_WIDTH_MAX
  return Math.round(px)
}

let _nextEventId = 1

export const useUiStore = create<UiState>((set, get) => ({
  engagementId: loadEngagementId(),
  events: [],
  theme: loadTheme(),
  paletteOpen: false,
  tabs: loadTabs(),
  activeTabId: loadActiveTabId(),
  inspectorOpen: loadInspectorOpen(),
  inspectorWidth: loadInspectorWidth(),
  focusedItem: null,
  setEngagementId: (id) => {
    // When the engagement changes, reset /run's live event buffer +
    // focused item so the new run starts on a clean slate. The previous
    // engagement remains viewable via /vault (events are NOT persisted
    // there — they were a transient WS buffer — but findings / notes
    // / creds all live in the vault on disk).
    const prev = get().engagementId
    persistEngagementId(id)
    if (id !== prev) {
      set({ engagementId: id, events: [], focusedItem: null })
    } else {
      set({ engagementId: id })
    }
  },
  appendEvent: (event) =>
    set((prev) => {
      const stamped: EventRecord = { ...event, _id: _nextEventId++ }
      const next = prev.events.length >= EVENTS_CAP
        ? [...prev.events.slice(prev.events.length - EVENTS_CAP + 1), stamped]
        : [...prev.events, stamped]
      return { events: next }
    }),
  clearEvents: () => set({ events: [] }),
  setTheme: (theme) => {
    persistTheme(theme)
    set({ theme })
  },
  toggleTheme: () => {
    const next: Theme = get().theme === 'dark' ? 'light' : 'dark'
    persistTheme(next)
    set({ theme: next })
  },
  openPalette: () => set({ paletteOpen: true }),
  closePalette: () => set({ paletteOpen: false }),
  togglePalette: () => set((s) => ({ paletteOpen: !s.paletteOpen })),
  openTab: (tab) =>
    set((s) => {
      const exists = s.tabs.some((t) => t.id === tab.id)
      const tabs = exists ? s.tabs : [...s.tabs, tab]
      persistTabs(tabs)
      persistActiveTabId(tab.id)
      return { tabs, activeTabId: tab.id }
    }),
  closeTab: (id) =>
    set((s) => {
      const idx = s.tabs.findIndex((t) => t.id === id)
      if (idx === -1) return {}
      const target = s.tabs[idx]
      if (!target.closeable) return {}
      const tabs = s.tabs.filter((t) => t.id !== id)
      let nextActive = s.activeTabId
      if (s.activeTabId === id) {
        // Focus the right neighbour, or the left one if we closed the
        // last tab. tabs[idx] is now what was tabs[idx+1] before the
        // filter, so it falls through naturally.
        const neighbour = tabs[idx] ?? tabs[idx - 1] ?? null
        nextActive = neighbour ? neighbour.id : null
      }
      persistTabs(tabs)
      persistActiveTabId(nextActive)
      return { tabs, activeTabId: nextActive }
    }),
  setActiveTabId: (id) => {
    persistActiveTabId(id)
    set({ activeTabId: id })
  },
  reorderTabs: (next) => {
    persistTabs(next)
    set({ tabs: next })
  },
  openInspector: () => {
    persistInspectorOpen(true)
    set({ inspectorOpen: true })
  },
  closeInspector: () => {
    persistInspectorOpen(false)
    set({ inspectorOpen: false })
  },
  toggleInspector: () => {
    const next = !get().inspectorOpen
    persistInspectorOpen(next)
    set({ inspectorOpen: next })
  },
  setInspectorWidth: (px) => {
    const clamped = clampInspectorWidth(px)
    persistInspectorWidth(clamped)
    set({ inspectorWidth: clamped })
  },
  setFocusedItem: (item) => set({ focusedItem: item }),
}))

/**
 * Translate a URL into a stable tab id. Route tabs are keyed by their
 * pathname; vault file tabs are keyed by `vault:${engagement}/${rel}`
 * so opening the same finding twice focuses the existing tab.
 */
export function tabIdForLocation(pathname: string, search: string): string | null {
  if (pathname === '/vault') {
    const params = new URLSearchParams(search)
    const engagement = params.get('engagement')
    const rel = params.get('rel')
    if (engagement && rel) return `vault:${engagement}/${rel}`
    return 'route:/vault'
  }
  if (
    pathname === '/config' ||
    pathname === '/run' ||
    pathname === '/flow' ||
    pathname === '/graph' ||
    pathname === '/board' ||
    pathname === '/bench' ||
    pathname === '/settings'
  ) {
    return `route:${pathname}`
  }
  return null
}

const ROUTE_TAB_DEFS: Record<string, { label: string; icon: string }> = {
  '/config': { label: 'Setup',    icon: 'Target' },
  '/run':    { label: 'Run',      icon: 'Activity' },
  '/flow':   { label: 'Flow',     icon: 'Workflow' },
  '/graph':  { label: 'Graph',    icon: 'Share2' },
  '/board':  { label: 'Board',    icon: 'PenSquare' },
  '/vault':  { label: 'Findings', icon: 'FolderOpen' },
  '/bench':  { label: 'Bench',    icon: 'BarChart3' },
  '/settings': { label: 'Settings', icon: 'KeyRound' },
}

/**
 * Build the WorkspaceTab corresponding to a URL. Returns null when the
 * URL doesn't represent a tabbable view (e.g. the root redirect).
 */
export function buildTabForLocation(pathname: string, search: string): WorkspaceTab | null {
  if (pathname === '/vault') {
    const params = new URLSearchParams(search)
    const engagement = params.get('engagement')
    const rel = params.get('rel')
    if (engagement && rel) {
      const label = rel.split('/').pop() || rel
      return {
        id: `vault:${engagement}/${rel}`,
        kind: 'vault',
        // Re-stringify so the path is canonical regardless of param order.
        path: `/vault?engagement=${encodeURIComponent(engagement)}&rel=${encodeURIComponent(rel)}`,
        label,
        icon: 'FileText',
        closeable: true,
      }
    }
  }
  const def = ROUTE_TAB_DEFS[pathname]
  if (!def) return null
  return {
    id: `route:${pathname}`,
    kind: 'route',
    path: pathname,
    label: def.label,
    icon: def.icon,
    // Route tabs are pinned: closing them would leave a sidebar item
    // pointing nowhere from the tab strip's perspective. Sidebar nav
    // re-focuses them; users don't need to ever close them.
    closeable: false,
  }
}
