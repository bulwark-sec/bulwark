/**
 * TabsBar — browser-style workspace tabs sitting above the TopBar.
 *
 * Each tab represents a route (Config/Run/Flow/Vault/Bench) or a vault
 * file the operator has drilled into. Click focuses + navigates; the
 * middle-click button or the inline X closes; framer-motion's Reorder
 * handles drag-to-reorder.
 *
 * Tabs are persisted by the store (localStorage), so the strip survives
 * reloads. The active tab is derived from the URL by App.useSyncTabs.
 */

import type { ComponentType } from 'react'
import { Reorder } from 'framer-motion'
import { useNavigate } from 'react-router-dom'
import {
  Activity,
  BarChart3,
  FileText,
  FolderOpen,
  KeyRound,
  PenSquare,
  Share2,
  Target,
  Workflow,
  X,
} from 'lucide-react'

import { useUiStore } from '@/lib/store'
import { cn } from '@/lib/cn'

const ICONS: Record<string, ComponentType<{ className?: string }>> = {
  Target, Activity, Workflow, FolderOpen, BarChart3, FileText, PenSquare, Share2, KeyRound,
}

export function TabsBar() {
  const tabs = useUiStore((s) => s.tabs)
  const activeTabId = useUiStore((s) => s.activeTabId)
  const setActiveTabId = useUiStore((s) => s.setActiveTabId)
  const closeTab = useUiStore((s) => s.closeTab)
  const reorderTabs = useUiStore((s) => s.reorderTabs)
  const navigate = useNavigate()

  if (tabs.length === 0) return null

  return (
    // Glass strip — translucent panel + hairline bottom border + slight sheen.
    // backdrop-blur-xl = real glass over the body's gradient mesh.
    <div
      className="relative flex shrink-0 items-stretch border-b border-[var(--glass-border)] bg-[var(--color-panel)] backdrop-blur-xl backdrop-saturate-180"
      style={{ height: 'var(--tabs-height)' }}
    >
      {/* Subtle top highlight to read as glass lit from above */}
      <span
        aria-hidden
        className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-white/10 to-transparent"
      />
      <Reorder.Group
        axis="x"
        values={tabs}
        onReorder={reorderTabs}
        className="flex flex-1 items-stretch overflow-x-auto"
      >
        {tabs.map((tab) => {
          const Icon = ICONS[tab.icon] ?? FileText
          const isActive = tab.id === activeTabId
          return (
            <Reorder.Item
              key={tab.id}
              value={tab}
              // No layout prop — framer's layout animations cause visible
              // saccades on WebKitGTK when the strip re-orders.
              className={cn(
                'group relative flex h-9 min-w-0 shrink-0 cursor-pointer select-none items-center gap-1.5 border-r border-[var(--color-border)] px-3 text-[12px] transition-colors',
                isActive
                  ? 'bg-[var(--color-bg)] text-[var(--color-fg)]'
                  : 'text-[var(--color-muted)] hover:bg-[var(--color-panel-2)] hover:text-[var(--color-fg)]',
              )}
              onClick={() => {
                setActiveTabId(tab.id)
                navigate(tab.path)
              }}
              onAuxClick={(e) => {
                // Middle-click closes — browser convention.
                if (e.button === 1 && tab.closeable) {
                  e.preventDefault()
                  closeTab(tab.id)
                }
              }}
            >
              {/* Active indicator: 1px violet line above the tab. */}
              {isActive && (
                <span
                  aria-hidden
                  className="pointer-events-none absolute inset-x-0 top-0 h-px bg-[var(--color-accent)]"
                />
              )}
              <Icon className="h-3.5 w-3.5 shrink-0" />
              <span className="max-w-[160px] truncate font-medium">{tab.label}</span>
              {tab.closeable ? (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation()
                    closeTab(tab.id)
                  }}
                  aria-label={`Close ${tab.label}`}
                  // Hidden by default, revealed on hover or when this is
                  // the active tab — keeps the strip calm.
                  className={cn(
                    'ml-1 flex h-4 w-4 shrink-0 items-center justify-center rounded text-[var(--color-muted)] transition-opacity hover:bg-[var(--color-border-strong)] hover:text-[var(--color-fg)]',
                    isActive ? 'opacity-70' : 'opacity-0 group-hover:opacity-70',
                  )}
                >
                  <X className="h-3 w-3" />
                </button>
              ) : (
                // Reserve space so pinned tabs have the same visual
                // rhythm as closeable ones.
                <span className="ml-1 h-4 w-4 shrink-0" aria-hidden />
              )}
            </Reorder.Item>
          )
        })}
      </Reorder.Group>
    </div>
  )
}
