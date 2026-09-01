// Single source of truth for timestamp rendering across all panels.
// Everything the backend emits (packet timestamp_ns, window_start_ns, the
// mitigation ISO strings) is UTC, so we render one canonical, millisecond-
// precise, explicitly-labelled UTC format. The timestamp is the join key an
// operator uses to correlate packet → classification → mitigation, so the
// format and precision must match everywhere.

/** Epoch milliseconds → "YYYY-MM-DD HH:MM:SS.mmm UTC". */
export function fmtEpochMs(ms: number): string {
  if (!Number.isFinite(ms)) return '—'
  // toISOString() is always "YYYY-MM-DDTHH:MM:SS.mmmZ" (UTC, 3-digit ms).
  return new Date(ms).toISOString().slice(0, 23).replace('T', ' ') + ' UTC'
}

/** Epoch nanoseconds (TimescaleDB *_ns columns) → canonical UTC string. */
export function fmtEpochNs(ns: number): string {
  if (!Number.isFinite(ns)) return '—'
  return fmtEpochMs(ns / 1_000_000)
}

/** Backend ISO-8601 string (mitigation created_at/enforced_at) → canonical UTC. */
export function fmtIso(s: string | null): string {
  if (!s) return '—'
  const ms = Date.parse(s)
  return Number.isNaN(ms) ? s : fmtEpochMs(ms)
}
