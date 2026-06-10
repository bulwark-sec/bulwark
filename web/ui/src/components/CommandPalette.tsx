/**
 * Cmd+K command palette. Linear/Raycast style.
 *
 * - Backdrop dims the page; click closes.
 * - Centered modal, ~640px wide, animates in 120ms.
 * - Input gets focus on open; ↑/↓ to move, ⏎ to run, ESC to close.
 * - Fuzzy match over label + keywords + category.
 * - Items grouped by category, with a hairline separator between groups.
 */

import { useEffect, useMemo, useRef, useState } from 'react'
import { AnimatePresence, motion } from 'framer-motion'
import { useNavigate } from 'react-router-dom'
import { ArrowUpRight, Search } from 'lucide-react'

import {
  buildCommands,
  filterCommands,
  type Command,
  type CommandCategory,
} from '@/lib/commands'
import { useUiStore } from '@/lib/store'
import { cn } from '@/lib/cn'

export function CommandPalette() {
  const isOpen = useUiStore((s) => s.paletteOpen)
  const close = useUiStore((s) => s.closePalette)
  const navigate = useNavigate()
  const inputRef = useRef<HTMLInputElement>(null)
  const listRef = useRef<HTMLDivElement>(null)

  const [query, setQuery] = useState('')
  const [activeIdx, setActiveIdx] = useState(0)

  // Build the live command list every render — it closes over the
  // current store snapshot (so e.g. the "Switch to light/dark" label
  // updates with the theme without extra wiring).
  // Subscribe to theme so the command set re-derives when the operator
  // flips it inside the palette (hoisted out of the deps array — calling
  // a hook there trips react-hooks/use-memo).
  const theme = useUiStore((s) => s.theme)
  const commands = useMemo(
    () => buildCommands({ navigate, store: useUiStore.getState() }),
    // isOpen + theme are intentional triggers; the store snapshot itself
    // is read fresh via getState() so it can't be a reactive dep.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [navigate, isOpen, theme],
  )

  const filtered = useMemo(() => filterCommands(commands, query), [commands, query])

  // Reset state every time the palette opens.
  useEffect(() => {
    if (!isOpen) return
    setQuery('')
    setActiveIdx(0)
    // Focus on the next tick so the input is mounted.
    const id = requestAnimationFrame(() => inputRef.current?.focus())
    return () => cancelAnimationFrame(id)
  }, [isOpen])

  // Clamp activeIdx when the result set shrinks.
  useEffect(() => {
    if (activeIdx >= filtered.length) setActiveIdx(Math.max(0, filtered.length - 1))
  }, [filtered.length, activeIdx])

  // Scroll the active item into view.
  useEffect(() => {
    const el = listRef.current?.querySelector<HTMLDivElement>(
      `[data-cmd-idx="${activeIdx}"]`,
    )
    el?.scrollIntoView({ block: 'nearest' })
  }, [activeIdx])

  const runActive = async () => {
    const cmd = filtered[activeIdx]
    if (!cmd) return
    close()
    await cmd.run()
  }

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowDown') {
      e.preventDefault()
      setActiveIdx((i) => Math.min(filtered.length - 1, i + 1))
    } else if (e.key === 'ArrowUp') {
      e.preventDefault()
      setActiveIdx((i) => Math.max(0, i - 1))
    } else if (e.key === 'Enter') {
      e.preventDefault()
      void runActive()
    } else if (e.key === 'Escape') {
      e.preventDefault()
      close()
    }
  }

  // Group filtered commands by category, preserving sort order within
  // each group. We render with a hairline separator + small category
  // label so the operator can scan groups at a glance.
  const groups = useMemo(() => groupByCategory(filtered), [filtered])

  return (
    <AnimatePresence>
      {isOpen && (
        <motion.div
          // backdrop
          key="palette-backdrop"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.12 }}
          onClick={close}
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/45 pt-[15vh]"
        >
          <motion.div
            key="palette-modal"
            initial={{ opacity: 0, scale: 0.97, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.97, y: -8 }}
            transition={{ duration: 0.16, ease: 'easeOut' }}
            onClick={(e) => e.stopPropagation()}
            onKeyDown={onKeyDown}
            role="dialog"
            aria-label="Command palette"
            className="w-[640px] max-w-[92vw] overflow-hidden rounded-xl border border-[var(--color-border-strong)] bg-[var(--color-panel)] shadow-2xl"
          >
            {/* Search row */}
            <div className="flex items-center gap-3 border-b border-[var(--color-border)] px-4 py-3">
              <Search className="h-4 w-4 shrink-0 text-[var(--color-muted)]" />
              <input
                ref={inputRef}
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Type a command, search…"
                className="w-full bg-transparent text-[15px] text-[var(--color-fg)] outline-none placeholder:text-[var(--color-muted)]"
              />
              <kbd className="rounded border border-[var(--color-border)] bg-[var(--color-panel-2)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--color-muted)]">
                ESC
              </kbd>
            </div>

            {/* Results */}
            <div
              ref={listRef}
              className="max-h-[50vh] overflow-y-auto py-1.5"
            >
              {filtered.length === 0 ? (
                <div className="px-4 py-8 text-center text-sm text-[var(--color-muted)]">
                  No command matches <span className="font-mono">{query}</span>
                </div>
              ) : (
                groups.map(([category, items], gi) => (
                  <div key={category} className={cn(gi > 0 && 'mt-1 border-t border-[var(--color-border)] pt-1')}>
                    <div className="px-4 pb-1 pt-2 text-[10px] font-medium uppercase tracking-[0.08em] text-[var(--color-muted)]">
                      {category}
                    </div>
                    {items.map((cmd) => {
                      const idx = filtered.findIndex((c) => c.id === cmd.id)
                      const active = idx === activeIdx
                      return (
                        <div
                          key={cmd.id}
                          data-cmd-idx={idx}
                          onMouseEnter={() => setActiveIdx(idx)}
                          onClick={() => { close(); void cmd.run() }}
                          className={cn(
                            'mx-1.5 flex cursor-pointer items-center gap-2 rounded-md px-2.5 py-2 text-[14px]',
                            active
                              ? 'bg-[var(--color-panel-2)] text-[var(--color-fg)]'
                              : 'text-[var(--color-fg)]',
                          )}
                        >
                          <span className="flex-1">{cmd.label}</span>
                          {cmd.hint && (
                            <span className="font-mono text-[11px] text-[var(--color-muted)]">{cmd.hint}</span>
                          )}
                          <ArrowUpRight className={cn(
                            'h-3.5 w-3.5 shrink-0 transition-opacity',
                            active ? 'opacity-70 text-[var(--color-accent)]' : 'opacity-0',
                          )} />
                        </div>
                      )
                    })}
                  </div>
                ))
              )}
            </div>

            {/* Footer hints */}
            <div className="flex items-center justify-between border-t border-[var(--color-border)] bg-[var(--color-panel-2)] px-4 py-2 text-[11px] text-[var(--color-muted)]">
              <div className="flex items-center gap-3">
                <KbdHint k="↑ ↓" label="navigate" />
                <KbdHint k="⏎" label="run" />
              </div>
              <div className="font-mono text-[10px]">
                {filtered.length} command{filtered.length !== 1 ? 's' : ''}
              </div>
            </div>
          </motion.div>
        </motion.div>
      )}
    </AnimatePresence>
  )
}

function KbdHint({ k, label }: { k: string; label: string }) {
  return (
    <span className="flex items-center gap-1">
      <kbd className="rounded border border-[var(--color-border)] bg-[var(--color-panel)] px-1.5 py-[1px] font-mono text-[10px] text-[var(--color-muted)]">
        {k}
      </kbd>
      <span>{label}</span>
    </span>
  )
}

function groupByCategory(items: Command[]): [CommandCategory, Command[]][] {
  const map = new Map<CommandCategory, Command[]>()
  for (const cmd of items) {
    const arr = map.get(cmd.category) ?? []
    arr.push(cmd)
    map.set(cmd.category, arr)
  }
  // Preferred order — Navigation first, Help last.
  const order: CommandCategory[] = ['Navigate', 'Engagement', 'Theme', 'Help']
  return order
    .filter((cat) => map.has(cat))
    .map<[CommandCategory, Command[]]>((cat) => [cat, map.get(cat)!])
}
