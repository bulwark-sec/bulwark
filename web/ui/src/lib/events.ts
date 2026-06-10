// Typed view of the fields the UI reads off /ws/events payloads.
//
// The backend emits ~20 event `type`s (tool.call, tool.result, step.start,
// llm.*, chain.*, race.phase, budget.spent, vault.note_written, session.*,
// propagation.suggested, reasoning, sandbox.image_pull, …). Rather than an
// exhaustive discriminated union that drifts every time the server adds a
// field, we type the UNION of fields the frontend actually consumes — all
// optional, narrowed by the event `type` at each read site — and keep an index
// signature for forward-compat. This removes the `as { name?: ... }` casts
// that littered the hot render path on /run and /flow. (4B.)

/** Argument bag carried by `tool.call` events. */
export interface EventArgs {
  kind?: string
  rel?: string
  [key: string]: unknown
}

/** Known optional fields across BULWARK /ws/events payloads. */
export interface BulwarkEventFields {
  /** Tool / chain / finding name (tool.call, chain.hypothesis, vault.*). */
  name?: string
  /** Arguments of a tool.call (kind/rel used to detect vault writes). */
  args?: EventArgs
  /** Finding severity 0-10 (vault.note_written / finding events). */
  severity?: number
  /** Short preview/snippet surfaced in the "now doing" panel. */
  preview?: string
  /** Race-to-flag phase label (race.phase). */
  phase?: string
  /** sandbox.image_pull status. */
  status?: string
  /** sandbox.image_pull layer id (nullable in the final summary event). */
  layer?: string | null
  /** ReAct step index. */
  step?: number
  /** Server-assigned monotonic sequence number (used for WS dedup). */
  seq?: number
}
