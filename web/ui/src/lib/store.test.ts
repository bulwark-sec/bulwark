import { beforeEach, describe, expect, it, vi } from 'vitest'

import {
  buildTabForLocation,
  isVaultMutationEvent,
  tabIdForLocation,
  useUiStore,
  type WorkspaceTab,
} from './store'

const ENGAGEMENT_ID_KEY = 'hellhound.engagementId'

beforeEach(() => {
  window.localStorage.clear()
  useUiStore.setState({ engagementId: null, events: [], tabs: [], activeTabId: null })
})

function tab(id: string, closeable = true): WorkspaceTab {
  return {
    id, kind: 'route', path: `/${id}`, label: id, icon: 'FileText', closeable,
  }
}

describe('useUiStore — engagement id', () => {
  it('persists the engagement id to localStorage', () => {
    useUiStore.getState().setEngagementId('eng-001')
    expect(useUiStore.getState().engagementId).toBe('eng-001')
    expect(window.localStorage.getItem(ENGAGEMENT_ID_KEY)).toBe('eng-001')
  })

  it('removes the persisted id when set back to null', () => {
    useUiStore.getState().setEngagementId('eng-001')
    useUiStore.getState().setEngagementId(null)
    expect(useUiStore.getState().engagementId).toBeNull()
    expect(window.localStorage.getItem(ENGAGEMENT_ID_KEY)).toBeNull()
  })

  it('clears events + focused item when switching to a different engagement', () => {
    // Buffer some events under engagement A.
    useUiStore.getState().setEngagementId('eng-A')
    useUiStore.getState().appendEvent({ type: 'tool.call', name: 'recon' })
    useUiStore.getState().appendEvent({ type: 'engagement.ready' })
    useUiStore.getState().setFocusedItem({
      kind: 'event',
      data: { type: 'tool.call', _id: 1 },
    })
    expect(useUiStore.getState().events).toHaveLength(2)

    // Switch to engagement B — the live buffer + selection from A must
    // not bleed into B's /run view.
    useUiStore.getState().setEngagementId('eng-B')

    expect(useUiStore.getState().engagementId).toBe('eng-B')
    expect(useUiStore.getState().events).toEqual([])
    expect(useUiStore.getState().focusedItem).toBeNull()
  })

  it('does NOT clear events when setting the same id (idempotent)', () => {
    useUiStore.getState().setEngagementId('eng-A')
    useUiStore.getState().appendEvent({ type: 'tool.call' })
    useUiStore.getState().setEngagementId('eng-A')  // same id again
    expect(useUiStore.getState().events).toHaveLength(1)
  })
})

describe('useUiStore — event buffer', () => {
  it('appends events in arrival order', () => {
    useUiStore.getState().appendEvent({ type: 'tool.call', name: 'recon' })
    useUiStore.getState().appendEvent({ type: 'engagement.done' })
    expect(useUiStore.getState().events.map((e) => e.type)).toEqual([
      'tool.call',
      'engagement.done',
    ])
  })

  it('clearEvents empties the buffer', () => {
    useUiStore.getState().appendEvent({ type: 'x' })
    useUiStore.getState().clearEvents()
    expect(useUiStore.getState().events).toEqual([])
  })
})

describe('isVaultMutationEvent', () => {
  it('is true for vault.note_written', () => {
    expect(isVaultMutationEvent({ type: 'vault.note_written', _id: 1 })).toBe(true)
  })

  it('is false for unrelated event types', () => {
    expect(isVaultMutationEvent({ type: 'tool.call', _id: 1 })).toBe(false)
    expect(isVaultMutationEvent({ type: 'tool.result', _id: 2 })).toBe(false)
    expect(isVaultMutationEvent({ type: 'step.start', _id: 3 })).toBe(false)
  })
})

describe('useUiStore — initialization', () => {
  it('seeds engagementId from a pre-existing localStorage value', async () => {
    window.localStorage.setItem(ENGAGEMENT_ID_KEY, 'restored-id')
    // The store reads localStorage once at module load — re-import to
    // re-run that initialization against the value just written.
    vi.resetModules()
    const { useUiStore: freshStore } = await import('./store')
    expect(freshStore.getState().engagementId).toBe('restored-id')
  })
})

describe('useUiStore — workspace tabs', () => {
  it('openTab adds a new tab and focuses it', () => {
    const t = tab('a')
    useUiStore.getState().openTab(t)
    expect(useUiStore.getState().tabs).toEqual([t])
    expect(useUiStore.getState().activeTabId).toBe('a')
  })

  it('openTab on an existing id just focuses (no duplicate)', () => {
    const t = tab('a')
    useUiStore.getState().openTab(t)
    useUiStore.getState().openTab(t)
    expect(useUiStore.getState().tabs).toHaveLength(1)
  })

  it('closeTab removes and focuses the right neighbour', () => {
    useUiStore.getState().openTab(tab('a'))
    useUiStore.getState().openTab(tab('b'))
    useUiStore.getState().openTab(tab('c'))
    useUiStore.getState().setActiveTabId('b')
    useUiStore.getState().closeTab('b')
    expect(useUiStore.getState().tabs.map((t) => t.id)).toEqual(['a', 'c'])
    expect(useUiStore.getState().activeTabId).toBe('c')
  })

  it('closeTab on the last tab focuses the previous one', () => {
    useUiStore.getState().openTab(tab('a'))
    useUiStore.getState().openTab(tab('b'))
    useUiStore.getState().setActiveTabId('b')
    useUiStore.getState().closeTab('b')
    expect(useUiStore.getState().activeTabId).toBe('a')
  })

  it('closeTab refuses to close a pinned (non-closeable) tab', () => {
    useUiStore.getState().openTab(tab('a', false))
    useUiStore.getState().closeTab('a')
    expect(useUiStore.getState().tabs.map((t) => t.id)).toEqual(['a'])
  })

  it('persists tabs and activeTabId to localStorage', () => {
    useUiStore.getState().openTab(tab('a'))
    expect(window.localStorage.getItem('hellhound.tabs')).toContain('"id":"a"')
    expect(window.localStorage.getItem('hellhound.activeTabId')).toBe('a')
  })
})

describe('useUiStore — inspector dock', () => {
  it('toggleInspector flips and persists', () => {
    expect(useUiStore.getState().inspectorOpen).toBe(false)
    useUiStore.getState().toggleInspector()
    expect(useUiStore.getState().inspectorOpen).toBe(true)
    expect(window.localStorage.getItem('hellhound.inspectorOpen')).toBe('1')
    useUiStore.getState().toggleInspector()
    expect(window.localStorage.getItem('hellhound.inspectorOpen')).toBe('0')
  })

  it('setInspectorWidth clamps to [280, 720]', () => {
    useUiStore.getState().setInspectorWidth(100)
    expect(useUiStore.getState().inspectorWidth).toBe(280)
    useUiStore.getState().setInspectorWidth(9999)
    expect(useUiStore.getState().inspectorWidth).toBe(720)
    useUiStore.getState().setInspectorWidth(400)
    expect(useUiStore.getState().inspectorWidth).toBe(400)
  })

  it('setFocusedItem accepts event and vault-file kinds', () => {
    const ev = { type: 'tool.call', _id: 1, name: 'recon' }
    useUiStore.getState().setFocusedItem({ kind: 'event', data: ev })
    expect(useUiStore.getState().focusedItem?.kind).toBe('event')
    useUiStore.getState().setFocusedItem({
      kind: 'vault-file',
      data: { engagement: 'acme', rel: 'findings/F-0001.md' },
    })
    expect(useUiStore.getState().focusedItem?.kind).toBe('vault-file')
    useUiStore.getState().setFocusedItem(null)
    expect(useUiStore.getState().focusedItem).toBeNull()
  })
})

describe('tab URL helpers', () => {
  it('tabIdForLocation maps routes to route:<path>', () => {
    expect(tabIdForLocation('/run', '')).toBe('route:/run')
    expect(tabIdForLocation('/vault', '')).toBe('route:/vault')
  })

  it('tabIdForLocation builds a vault file id from search params', () => {
    expect(tabIdForLocation('/vault', '?engagement=acme&rel=findings/F-0001.md'))
      .toBe('vault:acme/findings/F-0001.md')
  })

  it('buildTabForLocation produces a closeable vault tab with a filename label', () => {
    const t = buildTabForLocation('/vault', '?engagement=acme&rel=findings/F-0001.md')
    expect(t).toMatchObject({
      kind: 'vault',
      label: 'F-0001.md',
      closeable: true,
    })
  })

  it('buildTabForLocation produces a pinned route tab', () => {
    const t = buildTabForLocation('/run', '')
    expect(t).toMatchObject({ kind: 'route', closeable: false, label: 'Run' })
  })
})
