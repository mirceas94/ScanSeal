// History model: scan list rows, the "earlier scan of the same target" rule, and the verdict for a compare.
// Pure (relative imports only, no `@/`), so `npm --prefix ui test` runs it with Node's type stripping.
import type { Level } from "../components/SignalBand.tsx"
import type { Severity } from "./live.ts"
import { rank, type FindingFull, type StoredStatus, type ToolStatus } from "./results.ts"
import { SEV_LEVEL, SEV_WORD } from "./severity.ts"

/** One row of GET /api/history (no findings). */
export interface ScanRow {
  id: number
  started: number
  finished: number | null
  target_url: string
  source_path: string
  profile: string
  status: StoredStatus
  total: number
  counts: Record<string, number>
  tools?: ToolStatus[]
}

/** GET /api/history/{id}/diff */
export interface Diff {
  old: number
  new: number
  new_findings: FindingFull[]
  fixed: FindingFull[]
  unchanged: FindingFull[]
  severity_changed: { id: string; from: Severity; to: Severity; title: string }[]
  suppressed?: number // findings left out of every list because the user suppressed them
}

/** A repository scan stores its address as the source: there is no folder to read afterwards. */
export const isRepo = (source: string): boolean => /^https:\/\//i.test(source)

export const labelOf =(s: Pick<ScanRow, "target_url" | "source_path">): string => s.target_url || s.source_path || "(no target)"

/** Same rule as the backend's `previous_scan_id`: complete, same target + source, started earlier. A failed scan stores
 *  no findings and a cancelled one only some, so neither is a fair baseline. */
export function comparable(rows: ScanRow[], id: number): ScanRow[] {
  const s = rows.find((r) => r.id === id)
  if (!s) return []
  return rows
    .filter((r) => r.id !== id && r.finished !== null && r.status === "complete" && r.target_url === s.target_url && r.source_path === s.source_path && r.started < s.started)
    .sort((a, b) => b.started - a.started)
}

/** Tools that ran in the older scan and did not run in the newer one (broken, or not part of it at all, e.g. a
 *  lighter profile): their findings may only be unscanned. A scan stored before tool status existed has no list. */
export function coverageLost(old: ToolStatus[] = [], now: ToolStatus[] = []): string[] {
  if (!now.length) return []
  const okNow = new Set(now.filter((t) => t.status === "ok").map((t) => t.tool))
  return [...new Set(old.filter((t) => t.status === "ok").map((t) => t.tool))].filter((t) => !okNow.has(t))
}

export interface CompareVerdict {
  level: Level
  word: string
  text: string
}

/** "Fixed" means gone from the newer scan; that is only proof when it finished and lost no tool. */
export const fixedTrusted = (newer: Pick<ScanRow, "status">, lost: string[]): boolean => newer.status === "complete" && !lost.length

/** New findings and escalations decide the band. "Fixed" is only trusted when the newer scan finished and lost no tool. */
export function compareVerdict(diff: Diff, newer: Pick<ScanRow, "status">, lost: string[]): CompareVerdict {
  const fresh = diff.new_findings
  const worse = diff.severity_changed.filter((c) => rank(c.to) < rank(c.from))
  if (fresh.length || worse.length) {
    const sevs = [...fresh.map((f) => f.severity), ...worse.map((c) => c.to)]
    const top = sevs.reduce<Severity>((w, v) => (rank(v) < rank(w) ? v : w), sevs[0])
    const parts = [
      fresh.length && `${fresh.length} new ${fresh.length === 1 ? "finding" : "findings"}`,
      worse.length && `${worse.length} got worse`,
    ].filter(Boolean)
    const gone = fixedTrusted(newer, lost) ? `${diff.fixed.length} fixed.` : `${diff.fixed.length} gone, maybe only unscanned.`
    return { level: SEV_LEVEL[top], word: SEV_WORD[top], text: `${parts.join(", ")}, worst ${top}. ${gone}` }
  }
  if (newer.status !== "complete")
    return { level: "caution", word: "Partial", text: "The newer scan did not finish, so a finding that is gone may only be unscanned." }
  if (lost.length)
    return { level: "caution", word: "Partial", text: `${lost.join(", ")} ran before and did not run now, so a finding that is gone may only be unscanned.` }
  if (diff.fixed.length) return { level: "safe", word: "Better", text: `Nothing new. ${diff.fixed.length} fixed.` }
  return { level: "info", word: "No change", text: "The same findings as before." }
}
