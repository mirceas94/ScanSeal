// Per-target-type scan history suggestions for New Scan: combines SQLite scan history (/api/history)
// with local recent targets, deduplicated newest-first, never storing URLs containing credentials.
// Pure-safe so `npm --prefix ui test` runs it under Node.

export type TargetKind = "web" | "folder" | "repo"

export interface TargetBuckets {
  web: string[]
  folder: string[]
  repo: string[]
}

export interface HistoryLikeRow {
  target_url: string
  source_path: string
}

interface StorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

const RECENT_KEY = "sa.recent.targets"
const HIDDEN_KEY = "sa.hidden.targets"
const MAX_ITEMS = 12

const emptyBuckets = (): TargetBuckets => ({ web: [], folder: [], repo: [] })

function hasUrlUserinfo(url: string): boolean {
  try {
    const u = new URL(url.trim())
    return u.username !== "" || u.password !== ""
  } catch {
    return false
  }
}

function normKey(kind: TargetKind, value: string): string {
  const v = value.trim()
  if (kind === "web" || kind === "repo") return v.replace(/\/+$/, "").toLowerCase()
  return v.replace(/[\\/]+$/, "").toLowerCase()
}

function getStore(storage?: StorageLike): StorageLike | null {
  if (storage) return storage
  try {
    return typeof localStorage !== "undefined" ? localStorage : null
  } catch {
    return null
  }
}

function readBuckets(key: string, storage?: StorageLike): TargetBuckets {
  const out = emptyBuckets()
  try {
    const raw = getStore(storage)?.getItem(key)
    if (!raw) return out
    const parsed = JSON.parse(raw) as Partial<Record<TargetKind, unknown>>
    for (const k of ["web", "folder", "repo"] as const) {
      if (Array.isArray(parsed[k])) {
        out[k] = parsed[k].filter((x): x is string => typeof x === "string" && x.trim() !== "")
      }
    }
  } catch {
    /* ignore corrupt or blocked storage */
  }
  return out
}

function writeBuckets(key: string, buckets: TargetBuckets, storage?: StorageLike): void {
  try {
    getStore(storage)?.setItem(key, JSON.stringify(buckets))
  } catch {
    /* blocked storage */
  }
}

/** Splits GET /api/history rows (newest first) into web URLs, local folders, and GitHub repos. */
export function extractHistoryTargets(rows: HistoryLikeRow[]): TargetBuckets {
  const out = emptyBuckets()
  const seen: Record<TargetKind, Set<string>> = { web: new Set(), folder: new Set(), repo: new Set() }

  const push = (kind: TargetKind, raw: string) => {
    const val = raw.trim()
    if (!val) return
    if ((kind === "web" || kind === "repo") && hasUrlUserinfo(val)) return
    const key = normKey(kind, val)
    if (seen[kind].has(key)) return
    seen[kind].add(key)
    out[kind].push(val)
  }

  for (const r of rows) {
    if (r.target_url) push("web", r.target_url)
    const src = (r.source_path || "").trim()
    if (!src || /^imported:\s*/i.test(src)) continue
    if (/^https:\/\/github\.com\//i.test(src)) push("repo", src)
    else if (!/^https?:\/\//i.test(src)) push("folder", src)
  }
  return out
}

/** Merges local recent items ahead of history items, excluding dismissed items and deduplicating. */
export function mergeTargetLists(kind: TargetKind, local: string[], fromHistory: string[], hidden: string[] = [], limit = MAX_ITEMS): string[] {
  const hiddenKeys = new Set(hidden.map((h) => normKey(kind, h)))
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of [...local, ...fromHistory]) {
    const val = raw.trim()
    if (!val) continue
    if ((kind === "web" || kind === "repo") && hasUrlUserinfo(val)) continue
    const key = normKey(kind, val)
    if (hiddenKeys.has(key) || seen.has(key)) continue
    seen.add(key)
    out.push(val)
    if (out.length >= limit) break
  }
  return out
}

/** Filters dropdown items as the user types. Shows all items when empty or when the input already matches
 *  one item verbatim (so clicking an already-filled field lets you switch to another recent target). */
export function filterTargetSuggestions(items: string[], query: string, kind: TargetKind): string[] {
  const q = query.trim()
  if (!q) return items
  const qKey = normKey(kind, q)
  if (items.some((it) => normKey(kind, it) === qKey)) return items
  const low = q.toLowerCase()
  return items.filter((it) => it.toLowerCase().includes(low))
}

export function loadRecentTargets(storage?: StorageLike): TargetBuckets {
  return readBuckets(RECENT_KEY, storage)
}

export function loadHiddenTargets(storage?: StorageLike): TargetBuckets {
  return readBuckets(HIDDEN_KEY, storage)
}

/** Saves a target into recent suggestions (and un-hides it if it was previously dismissed). */
export function rememberTarget(kind: TargetKind, value: string, storage?: StorageLike): TargetBuckets {
  const val = value.trim()
  const recent = readBuckets(RECENT_KEY, storage)
  if (!val) return recent
  if ((kind === "web" || kind === "repo") && hasUrlUserinfo(val)) return recent

  const key = normKey(kind, val)
  recent[kind] = [val, ...recent[kind].filter((x) => normKey(kind, x) !== key)].slice(0, MAX_ITEMS)
  writeBuckets(RECENT_KEY, recent, storage)

  const hidden = readBuckets(HIDDEN_KEY, storage)
  if (hidden[kind].some((x) => normKey(kind, x) === key)) {
    hidden[kind] = hidden[kind].filter((x) => normKey(kind, x) !== key)
    writeBuckets(HIDDEN_KEY, hidden, storage)
  }
  return recent
}

/** Dismisses one suggestion from the dropdown (persisted so DB history won't immediately resurrect it). */
export function dismissTarget(kind: TargetKind, value: string, storage?: StorageLike): { recent: TargetBuckets; hidden: TargetBuckets } {
  const key = normKey(kind, value)
  const recent = readBuckets(RECENT_KEY, storage)
  recent[kind] = recent[kind].filter((x) => normKey(kind, x) !== key)
  writeBuckets(RECENT_KEY, recent, storage)

  const hidden = readBuckets(HIDDEN_KEY, storage)
  if (!hidden[kind].some((x) => normKey(kind, x) === key)) {
    hidden[kind] = [value.trim(), ...hidden[kind]].slice(0, 50)
    writeBuckets(HIDDEN_KEY, hidden, storage)
  }
  return { recent, hidden }
}
