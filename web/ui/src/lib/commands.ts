/**
 * Command registry — every action invocable from the Cmd+K palette.
 *
 * A command exposes:
 *   - id        : unique key (used by React key, telemetry)
 *   - label     : the line shown in the palette
 *   - hint      : optional second line (subtle, right-aligned shortcut)
 *   - category  : Navigate / Action / Engagement / Theme / Help
 *   - keywords  : extra strings the fuzzy filter matches against
 *   - run       : the side effect when the operator activates it
 *
 * Commands are produced by `buildCommands(ctx)` so they can close over
 * the live store + navigator (no globals leaking into the palette).
 */

import type { NavigateFunction } from 'react-router-dom'

import { apiPost } from '@/lib/api'
import { toast } from '@/components/ui/Toast'
import type { useUiStore } from '@/lib/store'

export type CommandCategory =
  | 'Navigate'
  | 'Engagement'
  | 'Theme'
  | 'Help'

export type Command = {
  id: string
  label: string
  hint?: string
  category: CommandCategory
  keywords?: string[]
  run: () => void | Promise<void>
}

type Store = ReturnType<typeof useUiStore.getState>

type Ctx = {
  navigate: NavigateFunction
  store: Store
}

type DemoResponse = { engagement_id: string }

export function buildCommands({ navigate, store }: Ctx): Command[] {
  return [
    // ---- Navigation ------------------------------------------------
    {
      id: 'nav.config',
      label: 'Go to Setup',
      hint: 'G C',
      category: 'Navigate',
      keywords: ['config', 'scope', 'setup', 'engagement form', 'target'],
      run: () => navigate('/config'),
    },
    {
      id: 'nav.run',
      label: 'Go to Live run',
      hint: 'G R',
      category: 'Navigate',
      keywords: ['timeline', 'events', 'stream'],
      run: () => navigate('/run'),
    },
    {
      id: 'nav.flow',
      label: 'Go to Flow',
      hint: 'G F',
      category: 'Navigate',
      keywords: ['sankey', 'data flow', 'ribbon', 'tools', 'vault', 'volumes'],
      run: () => navigate('/flow'),
    },
    {
      id: 'nav.graph',
      label: 'Go to Attack graph',
      hint: 'G G',
      category: 'Navigate',
      keywords: ['graph', 'attack surface', 'offensive', 'hosts', 'services', 'nodes', 'edges'],
      run: () => navigate('/graph'),
    },
    {
      id: 'nav.board',
      label: 'Go to Whiteboard',
      hint: 'G W',
      category: 'Navigate',
      keywords: ['board', 'whiteboard', 'canvas', 'chain'],
      run: () => navigate('/board'),
    },
    {
      id: 'nav.vault',
      label: 'Go to Findings',
      hint: 'G V',
      category: 'Navigate',
      keywords: ['vault', 'findings', 'notes', 'creds', 'browse'],
      run: () => navigate('/vault'),
    },
    {
      id: 'nav.bench',
      label: 'Go to Bench',
      hint: 'G B',
      category: 'Navigate',
      keywords: ['benchmark', 'htb', 'pwn rate'],
      run: () => navigate('/bench'),
    },
    {
      id: 'nav.settings',
      label: 'Go to Settings',
      hint: 'G S',
      category: 'Navigate',
      keywords: ['api keys', 'shodan', 'censys', 'virustotal', 'llm', 'tokens', 'secrets'],
      run: () => navigate('/settings'),
    },

    // ---- Engagement actions ---------------------------------------
    {
      id: 'engagement.demo',
      label: 'Spawn demo engagement',
      hint: 'no docker, no llm key',
      category: 'Engagement',
      keywords: ['try', 'fake', 'preview', 'scripted'],
      run: async () => {
        try {
          const resp = await apiPost<DemoResponse>('/api/engagements/demo', {})
          store.clearEvents()
          store.setEngagementId(resp.engagement_id)
          toast.info('Demo engagement spawned', { description: resp.engagement_id })
          navigate('/run')
        } catch {
          toast.error('Could not start demo')
        }
      },
    },
    {
      id: 'engagement.clear-events',
      label: 'Clear event timeline',
      category: 'Engagement',
      keywords: ['reset', 'empty', 'wipe'],
      run: () => {
        store.clearEvents()
        toast.success('Event timeline cleared')
      },
    },
    {
      id: 'engagement.detach',
      label: 'Detach current engagement',
      hint: 'forget the active id',
      category: 'Engagement',
      keywords: ['unselect', 'leave', 'switch'],
      run: () => {
        store.setEngagementId(null)
        toast.info('Detached from engagement')
      },
    },

    // ---- Theme ----------------------------------------------------
    {
      id: 'theme.toggle',
      label: store.theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme',
      category: 'Theme',
      keywords: ['dark', 'light', 'appearance', 'mode'],
      run: () => store.toggleTheme(),
    },

    // ---- View -----------------------------------------------------
    {
      id: 'view.inspector',
      label: store.inspectorOpen ? 'Close inspector dock' : 'Open inspector dock',
      hint: '⌘I',
      category: 'Theme',
      keywords: ['dock', 'panel', 'detail', 'right', 'sidebar'],
      run: () => store.toggleInspector(),
    },

    // ---- Help -----------------------------------------------------
    {
      id: 'help.shortcuts',
      label: 'Keyboard shortcuts',
      category: 'Help',
      keywords: ['help', 'keys', 'hotkeys'],
      run: () => {
        toast.info('Shortcuts', {
          description:
            '⌘K open palette · ESC close · ↑↓ navigate · ⏎ run',
          duration: 6000,
        })
      },
    },
  ]
}

// ---- Fuzzy filter ---------------------------------------------------
// Subsequence matching: every char of `query` must appear in `target`
// in order. Bonus score for matches at word boundaries.

export type ScoredCommand = Command & { _score: number }

export function filterCommands(commands: Command[], rawQuery: string): ScoredCommand[] {
  const query = rawQuery.trim().toLowerCase()
  if (!query) return commands.map((c) => ({ ...c, _score: 0 }))
  const scored: ScoredCommand[] = []
  for (const c of commands) {
    const haystack = [
      c.label,
      c.category,
      ...(c.keywords ?? []),
    ].join(' ').toLowerCase()
    const score = scoreMatch(haystack, query)
    if (score > 0) {
      scored.push({ ...c, _score: score })
    }
  }
  scored.sort((a, b) => b._score - a._score)
  return scored
}

function scoreMatch(target: string, query: string): number {
  let score = 0
  let lastIndex = -1
  for (const ch of query) {
    const idx = target.indexOf(ch, lastIndex + 1)
    if (idx === -1) return 0  // missing char → no match
    // word boundary bonus
    if (idx === 0 || /\s|[._-]/.test(target[idx - 1])) score += 4
    // adjacency bonus
    if (idx === lastIndex + 1) score += 2
    score += 1
    lastIndex = idx
  }
  return score
}
