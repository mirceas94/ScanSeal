// History model: scan list rows, the "earlier scan of the same target" rule, and the verdict for a compare.
// Pure (relative imports only, no `@/`), so `npm --prefix ui test` runs it with Node's type stripping.
import type { Level } from "../components/SignalBand.tsx"
import type { Severity } from "./live.ts"
import { placeOf, rank, sortFindings, toolsOf, type FindingFull, type StoredStatus, type ToolStatus } from "./results.ts"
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
  project_id?: number | null
  exclude_paths?: string[]
  excluded_count?: number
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

export type DiffKind = "new" | "changed" | "fixed" | "unchanged"

export interface DiffItem {
  kind: DiffKind
  finding: FindingFull
  scanId: number
  fromSeverity?: Severity
  toSeverity?: Severity
}

export interface DiffCounts {
  all: number
  new: number
  changed: number
  fixed: number
  unchanged: number
}

function fallbackFinding(c: Diff["severity_changed"][number]): FindingFull {
  return {
    id: c.id,
    severity: c.to,
    title: c.title,
    description: null,
    remediation: null,
    evidence: null,
    location: null,
    file_path: null,
    line_number: null,
    endpoint: null,
    method: null,
    scanner_name: "",
    rule_id: null,
    owasp_category: null,
    tool_source: null,
    references: null,
    cve_ids: null,
    cwe_ids: null,
    cvss_score: null,
  }
}

/** Flatten a diff payload into a single inspectable list ordered New -> Severity changed -> Fixed -> Unchanged.
 *  Severity-changed rows are paired with their full FindingFull from `unchanged` and removed from the Unchanged bucket. */
export function buildDiffItems(diff: Diff, newId: number, oldId: number): DiffItem[] {
  const unchangedById = new Map(diff.unchanged.map((f) => [f.id, f]))
  const changedIds = new Set(diff.severity_changed.map((c) => c.id))

  const fresh: DiffItem[] = sortFindings(diff.new_findings).map((finding) => ({
    kind: "new",
    finding,
    scanId: newId,
  }))

  const changed: DiffItem[] = [...diff.severity_changed]
    .map((c) => {
      const full = unchangedById.get(c.id)
      const finding = full ? { ...full, severity: c.to } : fallbackFinding(c)
      return {
        kind: "changed" as const,
        finding,
        scanId: newId,
        fromSeverity: c.from,
        toSeverity: c.to,
      }
    })
    .sort((a, b) => {
      const aWorse = rank(a.toSeverity!) < rank(a.fromSeverity!) ? 0 : 1
      const bWorse = rank(b.toSeverity!) < rank(b.fromSeverity!) ? 0 : 1
      return aWorse - bWorse || rank(a.finding.severity) - rank(b.finding.severity) || a.finding.title.localeCompare(b.finding.title)
    })

  const fixed: DiffItem[] = sortFindings(diff.fixed).map((finding) => ({
    kind: "fixed",
    finding,
    scanId: oldId,
  }))

  const same: DiffItem[] = sortFindings(diff.unchanged.filter((f) => !changedIds.has(f.id))).map((finding) => ({
    kind: "unchanged",
    finding,
    scanId: newId,
  }))

  return [...fresh, ...changed, ...fixed, ...same]
}

export function diffCounts(items: DiffItem[]): DiffCounts {
  const counts: DiffCounts = { all: items.length, new: 0, changed: 0, fixed: 0, unchanged: 0 }
  for (const item of items) counts[item.kind]++
  return counts
}

export function filterDiffItems(items: DiffItem[], kind: "all" | DiffKind, severities: Severity[], query: string): DiffItem[] {
  const q = query.trim().toLowerCase()
  const sevSet = severities.length ? new Set(severities) : null
  return items.filter((item) => {
    if (kind !== "all" && item.kind !== kind) return false
    if (sevSet) {
      const matchSev =
        sevSet.has(item.finding.severity) ||
        (item.fromSeverity !== undefined && sevSet.has(item.fromSeverity)) ||
        (item.toSeverity !== undefined && sevSet.has(item.toSeverity))
      if (!matchSev) return false
    }
    if (q) {
      const f = item.finding
      const hay = [
        f.id,
        f.title,
        f.description,
        placeOf(f),
        f.rule_id,
        f.owasp_category,
        ...toolsOf(f),
        ...(f.cve_ids ?? []),
        ...(f.cwe_ids ?? []),
      ]
        .filter(Boolean)
        .join("\n")
        .toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

/** Filter rows to one saved project (null = all projects / ad-hoc scans). */
export function filterScansByProject(rows: ScanRow[], projectId: number | null): ScanRow[] {
  if (projectId === null) return rows
  return rows.filter((r) => r.project_id === projectId)
}

export function filterScanRows(rows: ScanRow[], query: string): ScanRow[] {
  const q = query.trim().toLowerCase()
  if (!q) return rows
  return rows.filter((r) => {
    const hay = [`#${r.id}`, String(r.id), labelOf(r), r.target_url, r.source_path, r.profile, r.status]
      .filter(Boolean)
      .join(" ")
      .toLowerCase()
    return hay.includes(q)
  })
}

export function groupScansForSwitcher(
  rows: ScanRow[],
  current: Pick<ScanRow, "id" | "target_url" | "source_path">,
): { sameTarget: ScanRow[]; other: ScanRow[] } {
  const sorted = [...rows].sort((a, b) => b.started - a.started || b.id - a.id)
  const sameTarget: ScanRow[] = []
  const other: ScanRow[] = []
  for (const r of sorted) {
    if (r.target_url === current.target_url && r.source_path === current.source_path) sameTarget.push(r)
    else other.push(r)
  }
  return { sameTarget, other }
}
