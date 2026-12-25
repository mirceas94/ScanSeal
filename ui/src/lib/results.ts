// Results model: one stored scan -> verdict, filters, groups and safe links. Pure (type-only imports), so
// `npm --prefix ui test` runs it with Node's type stripping.
import type { Severity } from "@/lib/live"

export interface FindingFull {
  id: string
  severity: Severity
  title: string
  description: string | null
  remediation: string | null
  evidence: string | null
  location: string | null
  file_path: string | null
  line_number: number | null
  endpoint: string | null
  method: string | null
  scanner_name: string
  rule_id: string | null
  owasp_category: string | null
  tool_source: string[] | null
  references: string[] | null
  cve_ids: string[] | null
  cwe_ids: string[] | null
  cvss_score: number | null
  // exploitation data, added when a scan is read; missing means "no data", never "not exploited"
  epss?: number // 0-1 chance of exploitation in the next 30 days
  epss_percentile?: number
  known_exploited?: boolean // listed in the CISA KEV catalog
  kev_added?: string | null
  suppressed?: Suppression // present only while a suppression applies (not expired)
}

/** A finding the user marked as a false positive or an accepted risk (kept in history, hidden from counts and exports). */
export interface Suppression {
  status: "false_positive" | "accepted"
  reason: string
  created: number // unix seconds
  expires: number | null // unix seconds, null = until undone
}

export const SUPPRESS_WORD: Record<Suppression["status"], string> = { false_positive: "False positive", accepted: "Accepted risk" }

export type StoredStatus = "running" | "complete" | "cancelled" | "failed"

export interface StoredScan {
  id: number
  started: number
  finished: number | null
  target_url: string
  source_path: string
  profile: string
  status: StoredStatus
  total: number
  counts: Record<string, number> // as stored: includes suppressed findings
  suppressed?: number // how many findings carry a suppression
  enrichment?: { epss_date: string | null; kev_version: string | null } // null = that feed was never downloaded
  tools?: ToolStatus[] // [] for scans saved before tool status was stored
  project_id?: number | null // saved project this scan ran under (absent/null = ad-hoc)
  exclude_paths?: string[] // path exclusion patterns that were active for this scan
  excluded_count?: number // findings filtered out by the path exclusions
  findings: FindingFull[]
}

export type ToolOutcome = "ok" | "failed" | "timeout" | "missing" | "skipped"

/** Last `tool_status` of one tool in a scan, stored with the scan. */
export interface ToolStatus {
  tool: string
  status: ToolOutcome
  findings: number
  detail: string
  phase?: string
}

/** Tag tone and word for a tool's state, shared by the Scan and Results screens. */
export const TOOL_TAG: Record<string, { tone: "plain" | "caution" | "warn" | "safe"; word: string }> = {
  running: { tone: "caution", word: "Running" },
  ok: { tone: "safe", word: "OK" },
  failed: { tone: "warn", word: "Failed" },
  timeout: { tone: "warn", word: "Timed out" },
  missing: { tone: "plain", word: "Missing" },
  skipped: { tone: "plain", word: "Skipped" },
}

/** Tools that should have run and did not: these make a result incomplete. Skipped is a choice, not a problem. */
export function brokenTools(tools: ToolStatus[] = []): ToolStatus[] {
  return tools.filter((t) => t.status === "missing" || t.status === "failed" || t.status === "timeout")
}

export const ORDER: Severity[] = ["Critical", "High", "Medium", "Low", "Info"]
const RANK: Record<string, number> = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 }

export function rank(s: string): number {
  return RANK[s] ?? 5
}

/** Fix order (design contract): severity, then known exploited first, then the higher exploitation chance (EPSS),
 *  then how many tools found it (more first), then location, then CVSS (high first), then title. */
export function sortFindings(list: FindingFull[]): FindingFull[] {
  return [...list].sort(
    (a, b) =>
      rank(a.severity) - rank(b.severity) ||
      Number(!!b.known_exploited) - Number(!!a.known_exploited) ||
      (b.epss ?? -1) - (a.epss ?? -1) ||
      toolsOf(b).length - toolsOf(a).length ||
      placeOf(a).localeCompare(placeOf(b)) ||
      (b.cvss_score ?? -1) - (a.cvss_score ?? -1) ||
      a.title.localeCompare(b.title),
  )
}

/** Open findings per severity: a suppressed finding is not counted. */
export function countBySeverity(list: FindingFull[]): Record<Severity, number> {
  const c: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 }
  for (const f of list) if (f.severity in c && !f.suppressed) c[f.severity]++
  return c
}

export function toolsOf(f: FindingFull): string[] {
  const t = (f.tool_source ?? []).filter(Boolean)
  return t.length ? t : f.scanner_name ? [f.scanner_name] : []
}

export const NOT_MAPPED = "Not mapped"

export interface Filters {
  severities: Severity[] // empty = all
  tool: string // "" = all
  owasp: string // "" = all
  query: string
  showSuppressed: boolean // suppressed findings are hidden unless this is on
  exploited: boolean // only findings the CISA KEV catalog lists as exploited
}

export const NO_FILTERS: Filters = { severities: [], tool: "", owasp: "", query: "", showSuppressed: false, exploited: false }

export function filtersActive(f: Filters): boolean {
  return f.severities.length > 0 || !!f.tool || !!f.owasp || !!f.query.trim() || f.showSuppressed || f.exploited
}

/** "97%" for a 0.97 EPSS score; under 1% reads "<1%" so a small number never shows as 0. */
export function epssText(epss: number): string {
  const p = epss * 100
  return p > 0 && p < 1 ? "<1%" : `${Math.round(p)}%`
}

function haystack(f: FindingFull): string {
  return [f.id, f.title, f.location, f.endpoint, f.rule_id, f.owasp_category, f.description, ...(f.cwe_ids ?? []), ...(f.cve_ids ?? []), ...toolsOf(f)]
    .filter(Boolean)
    .join("\n")
    .toLowerCase()
}

export function applyFilters(list: FindingFull[], f: Filters): FindingFull[] {
  const q = f.query.trim().toLowerCase()
  return list.filter(
    (x) =>
      (f.showSuppressed || !x.suppressed) &&
      (!f.exploited || !!x.known_exploited) &&
      (!f.severities.length || f.severities.includes(x.severity)) &&
      (!f.tool || toolsOf(x).includes(f.tool)) &&
      (!f.owasp || (x.owasp_category || NOT_MAPPED) === f.owasp) &&
      (!q || haystack(x).includes(q)),
  )
}

/** Values of a facet with how many findings carry them, most first. */
export function facet(list: FindingFull[], of: "tool" | "owasp"): { value: string; count: number }[] {
  const n = new Map<string, number>()
  for (const x of list) {
    const keys = of === "tool" ? toolsOf(x) : [x.owasp_category || NOT_MAPPED]
    for (const k of new Set(keys)) n.set(k, (n.get(k) ?? 0) + 1)
  }
  return [...n].map(([value, count]) => ({ value, count })).sort((a, b) => b.count - a.count || a.value.localeCompare(b.value))
}

export type GroupBy = "fix" | "severity" | "tool" | "owasp"

export interface Group {
  key: string
  title: string
  items: FindingFull[]
}

/** "fix": Critical and High first (full labels), everything else after. A finding sits under every tool that
 *  reported it when grouped by tool, so a tool group and the same tool filter show the same rows. */
export function groupFindings(list: FindingFull[], by: GroupBy): Group[] {
  const sorted = sortFindings(list)
  if (by === "fix") {
    const top = sorted.filter((f) => rank(f.severity) <= 1)
    const rest = sorted.filter((f) => rank(f.severity) > 1)
    return [
      { key: "fix", title: "Fix first", items: top },
      { key: "rest", title: "Then these", items: rest },
    ].filter((g) => g.items.length)
  }
  const map = new Map<string, FindingFull[]>()
  for (const f of sorted) {
    const keys = by === "severity" ? [f.severity] : by === "tool" ? toolsOf(f) : [f.owasp_category || NOT_MAPPED]
    for (const k of new Set(keys.length ? keys : ["Unknown"])) map.set(k, [...(map.get(k) ?? []), f])
  }
  const groups = [...map].map(([key, items]) => ({ key, title: key, items }))
  return by === "severity" ? groups.sort((a, b) => rank(a.key) - rank(b.key)) : groups.sort((a, b) => b.items.length - a.items.length || a.key.localeCompare(b.key))
}

export interface Verdict {
  level: "danger" | "warn" | "caution" | "notice" | "info"
  word: string
  text: string
}

const WORST: Record<Severity, Verdict["level"]> = { Critical: "danger", High: "warn", Medium: "caution", Low: "notice", Info: "info" }
const WORD: Record<Severity, string> = { Critical: "Danger", High: "Warning", Medium: "Caution", Low: "Notice", Info: "Info" }

/** The band above the results. A failed scan kept nothing, a cancelled one is partial, tools that did not run are
 *  named, and no findings is never presented as safe. Old scans have no tool status, so they say so. */
export function verdictOf(status: StoredStatus, counts: Record<Severity, number>, tools: ToolStatus[] = [], suppressed = 0): Verdict {
  const total = ORDER.reduce((n, s) => n + counts[s], 0)
  // suppressed findings are not in `counts`; say so, or a scan with only suppressed findings would read as clean
  const hidden = suppressed > 0 ? ` ${suppressed} suppressed ${suppressed === 1 ? "finding is" : "findings are"} not counted.` : ""
  const worst = ORDER.find((s) => counts[s] > 0)
  if (status === "failed") return { level: "info", word: "Scan failed", text: "The scan stopped with an error and kept no findings." }
  if (status === "running") return { level: "info", word: "Still running", text: "This scan has not finished, so the list may change." }
  const partial = status === "cancelled" ? " The scan was cancelled, so this list is partial." : ""
  const broken = brokenTools(tools)
  const notRun = broken.length
    ? ` ${broken.length} ${broken.length === 1 ? "tool" : "tools"} did not run: ${broken.map((t) => t.tool).join(", ")}.`
    : ""
  if (!worst) {
    if (broken.length) {
      return { level: "caution", word: "Incomplete", text: `No findings from the tools that ran, but that is not a clean result.${notRun}${partial}${hidden}` }
    }
    return {
      level: "info",
      word: suppressed > 0 ? "No open findings" : "No findings",
      text:
        suppressed > 0
          ? `${suppressed === 1 ? "The one finding is" : `All ${suppressed} findings are`} suppressed, so none is open. Suppressed is not fixed.${partial}`
          : tools.length
            ? `Every tool that ran reported nothing. That is not a guarantee: tools only find what they look for.${partial}`
            : `No tool reported a finding. That is not a guarantee: a tool that was missing or skipped would look the same.${partial}`,
    }
  }
  return { level: WORST[worst], word: WORD[worst], text: `${total} ${total === 1 ? "finding" : "findings"}, worst ${worst}.${notRun}${partial}${hidden}` }
}

export interface Certificate {
  stamp: "NOT READY" | "READY" | "INCOMPLETE" | "IN PROGRESS" | "NO RESULT"
  tone: "danger" | "safe" | "plain"
  line: string
  notTested: ToolStatus[] // missing, failed, timed-out and skipped tools: nothing is silently skipped
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** The certificate stamp. Rule (confirmed 2026-11-14): NOT READY on any Critical or High defect or a failed tool;
 *  a missing tool or a cancelled scan can never make it READY, it reads INCOMPLETE. */
export function certificateOf(status: StoredStatus, counts: Record<Severity, number>, tools: ToolStatus[] = []): Certificate {
  const notTested = tools.filter((t) => t.status !== "ok")
  const blockers = counts.Critical + counts.High
  const failed = tools.filter((t) => t.status === "failed" || t.status === "timeout")
  if (status === "failed") return { stamp: "NO RESULT", tone: "plain", line: "The scan stopped with an error and kept no findings.", notTested }
  if (status === "running") return { stamp: "IN PROGRESS", tone: "plain", line: "This scan has not finished, so the list may change.", notTested }
  if (blockers || failed.length) {
    const why = [blockers && `${plural(blockers, "defect blocks", "defects block")} release`, failed.length && `${plural(failed.length, "tool", "tools")} failed`]
    return { stamp: "NOT READY", tone: "danger", line: why.filter(Boolean).join(", "), notTested }
  }
  const missing = notTested.filter((t) => t.status === "missing")
  if (status === "cancelled" || missing.length || !tools.length) {
    const line = status === "cancelled" ? "The scan was cancelled, so this list is partial." : missing.length ? `${plural(missing.length, "tool was", "tools were")} not installed, so this is not a clean result.` : "Tool status was not recorded for this scan."
    return { stamp: "INCOMPLETE", tone: "plain", line, notTested }
  }
  return { stamp: "READY", tone: "safe", line: "No Critical or High defect. Tools only find what they look for.", notTested }
}

// ---- links: built only from values that pass a strict check -------------------------------------------------

export function safeUrl(raw: string): string | null {
  try {
    const u = new URL(raw)
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : null
  } catch {
    return null
  }
}

export function cweUrl(id: string): string | null {
  const m = /^CWE-(\d{1,5})$/.exec(id.trim())
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null
}

export function cveUrl(id: string): string | null {
  const m = /^CVE-(\d{4})-(\d{4,7})$/i.exec(id.trim())
  return m ? `https://nvd.nist.gov/vuln/detail/CVE-${m[1]}-${m[2]}` : null
}

/** Where a finding is: file and line, or the endpoint with its method. */
export function placeOf(f: FindingFull): string {
  if (f.file_path) return f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path
  if (f.endpoint) return f.method ? `${f.method} ${f.endpoint}` : f.endpoint
  return f.location ?? ""
}

/** File name from a Content-Disposition header, only plain safe characters. */
export function fileNameFrom(header: string | null, fallback: string): string {
  const m = /filename="?([\w-][\w.-]*)"?/.exec(header ?? "") // never starts with a dot: no "..", no hidden names
  return m ? m[1] : fallback
}
