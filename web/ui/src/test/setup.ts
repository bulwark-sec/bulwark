// Vitest setup — runs before any test module loads.
//
// jsdom in this toolchain exposes `window` and `document` but not
// `window.localStorage`. src/lib/store.ts reads localStorage at import
// time, so the polyfill must be installed here (setupFiles run before the
// test file and its imports), not in a per-test beforeEach.

class MemoryStorage {
  private store = new Map<string, string>()

  get length(): number {
    return this.store.size
  }

  clear(): void {
    this.store.clear()
  }

  getItem(key: string): string | null {
    return this.store.has(key) ? (this.store.get(key) as string) : null
  }

  setItem(key: string, value: string): void {
    this.store.set(key, String(value))
  }

  removeItem(key: string): void {
    this.store.delete(key)
  }

  key(index: number): string | null {
    return Array.from(this.store.keys())[index] ?? null
  }
}

const storage = new MemoryStorage()
Object.defineProperty(globalThis, 'localStorage', {
  value: storage,
  configurable: true,
})
Object.defineProperty(window, 'localStorage', {
  value: storage,
  configurable: true,
})

// jsdom doesn't implement element scrolling — stub the methods component
// effects call (the Run feed auto-scrolls, the command palette scrollIntoView).
if (typeof Element !== 'undefined') {
  Element.prototype.scrollTo = Element.prototype.scrollTo || (() => {})
  Element.prototype.scrollIntoView = Element.prototype.scrollIntoView || (() => {})
}

// jsdom lacks ResizeObserver — the /graph canvas observes its size for the
// minimap viewport rectangle. A no-op stub is enough for tests.
if (typeof globalThis.ResizeObserver === 'undefined') {
  class ResizeObserverStub {
    observe(): void {}
    unobserve(): void {}
    disconnect(): void {}
  }
  globalThis.ResizeObserver = ResizeObserverStub as unknown as typeof ResizeObserver
}
