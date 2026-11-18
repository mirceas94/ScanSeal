// Live scan model: folds the event stream of /api/scans/{id}/stream into what the Scan screen shows.
// Pure (no React, no `@/` imports) so `npm --prefix ui test` can run it with Node's type stripping.

export interface ScanEvent {
  type: string
  phase?: string
  tool?: string
  pct?: number | null
  tool_pct?: number | null
  overall?: number
  eta_seconds?: number | null
  elapsed?: number
  message?: string
  data?: Record<string, unknown> | null
  ts?: number
  state?: string // only on the closing `end` event
  history_id?: number | null // only on `end`
}

export type ScanState = "running" | "complete" | "cancelled" | "failed"
export type PhaseState = "pending" | "running" | "done" | "errors"
export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info"
export const SEVERITIES: Severity[] = ["Critical", "High", "Medium", "Low", "Info"]

export interface PhaseRow {
  key: string
  label: string
  state: PhaseState
  pct: number
  findings: number | null
  errors: string[]
}

export interface ToolRow {
  tool: string
  phase: string
  pct: number | null // null = the tool reports no percentage
  status: string // running | ok | failed | timeout | missing | skipped
  findings: number | null
  detail: string
  message: string
}

export interface FindingRow {
  id: string
  severity: Severity
  title: string
  location: string
  tool: string
}

export interface LogLine {
  ts: number
  tool: string
  message: string
}

export interface LiveState {
  count: number // events applied so far = the `since` index of the next one
  state: ScanState
  ended: boolean
  phases: PhaseRow[]
  tools: ToolRow[]
  findings: FindingRow[] // arrival order
  severity: Record<string, Severity> // finding id -> severity (an update can change it)
  slot: Record<string, number> // finding id -> index in `findings`
  log: LogLine[]
  overall: number
  elapsed: number
  clockTs: number // server time (s) at which `elapsed` and `eta` were measured
  message: string
  error: string
  historyId: number | null
}

export const LOG_CAP = 1000

export function emptyLive(): LiveState {
  return {
    count: 0, state: "running", ended: false, phases: [], tools: [], findings: [], severity: {}, slot: {}, log: [],
    overall: 0, elapsed: 0, clockTs: 0, message: "", error: "", historyId: null,
  }
}

const str = (v: unknown): string => (typeof v === "string" ? v : "")
const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null)

function asSeverity(v: unknown): Severity {
  return SEVERITIES.includes(v as Severity) ? (v as Severity) : "Info"
}

function findingRow(d: Record<string, unknown>): FindingRow {
  const file = str(d.file_path)
  const line = num(d.line_number)
  const sources = Array.isArray(d.tool_source) ? d.tool_source.filter((t) => typeof t === "string") : []
  return {
    id: str(d.id),
    severity: asSeverity(d.severity),
    title: str(d.title) || str(d.type) || "Untitled finding",
    location: str(d.location) || str(d.endpoint) || (file ? (line ? `${file}:${line}` : file) : ""),
    tool: sources.join(", ") || str(d.scanner_name),
  }
}

function phaseOf(s: LiveState, key: string, label = key): PhaseRow {
  let p = s.phases.find((x) => x.key === key)
  if (!p) {
    p = { key, label, state: "pending", pct: 0, findings: null, errors: [] }
    s.phases.push(p)
  }
  return p
}

function toolOf(s: LiveState, tool: string, phase: string): ToolRow {
  let t = s.tools.find((x) => x.tool === tool)
  if (!t) {
    t = { tool, phase, pct: null, status: "running", findings: null, detail: "", message: "" }
    s.tools.push(t)
  }
  return t
}

function log(s: LiveState, ev: ScanEvent, message: string, tool = ev.tool ?? ""): void {
  s.log.push({ ts: ev.ts ?? 0, tool, message })
  if (s.log.length > LOG_CAP) s.log.splice(0, s.log.length - LOG_CAP)
}

function apply(s: LiveState, ev: ScanEvent): void {
  if (["progress", "phase_started", "phase_done", "complete"].includes(ev.type)) {
    if (num(ev.overall) !== null) s.overall = ev.overall as number
  }
  if (num(ev.elapsed) !== null && num(ev.ts) !== null) {
    s.elapsed = ev.elapsed as number
    s.clockTs = ev.ts as number
  }
  const d = ev.data ?? {}
  switch (ev.type) {
    case "plan": {
      const list = Array.isArray(d.phases) ? d.phases : []
      for (const p of list) {
        const r = p as Record<string, unknown>
        const key = str(r.key)
        if (key) phaseOf(s, key).label = str(r.label) || key
      }
      break
    }
    case "phase_started": {
      const p = phaseOf(s, ev.phase ?? "", ev.message || ev.phase)
      p.state = "running"
      s.message = ev.message ?? ""
      log(s, ev, ev.message ?? "")
      break
    }
    case "progress": {
      if (ev.phase) phaseOf(s, ev.phase).pct = num(ev.pct) ?? 0
      if (ev.tool) {
        const t = toolOf(s, ev.tool, ev.phase ?? "")
        if (t.status === "running") t.pct = num(ev.tool_pct)
        t.message = ev.message ?? ""
      }
      if (ev.message) s.message = ev.message
      break
    }
    case "log":
      log(s, ev, ev.message ?? "")
      break
    case "finding":
    case "finding_updated": {
      const row = findingRow(d)
      if (!row.id) break
      const i = s.slot[row.id]
      if (i !== undefined) s.findings[i] = row
      else s.slot[row.id] = s.findings.push(row) - 1
      s.severity[row.id] = row.severity
      break
    }
    case "tool_status": {
      const name = str(d.tool) || ev.tool || ""
      if (!name) break
      const t = toolOf(s, name, ev.phase ?? "")
      t.status = str(d.status) || ev.message || "ok"
      t.findings = num(d.findings)
      t.detail = str(d.detail)
      if (t.status === "ok") t.pct = 100
      else log(s, ev, `${t.status}${t.detail ? ` - ${t.detail}` : ""}`, name) // the log line shows the tool name
      break
    }
    case "error": {
      const p = ev.phase ? phaseOf(s, ev.phase) : s.phases.find((x) => x.state === "running")
      p?.errors.push(ev.message ?? "")
      log(s, ev, ev.message ?? "")
      break
    }
    case "phase_done": {
      const p = phaseOf(s, ev.phase ?? "")
      p.state = p.errors.length ? "errors" : "done"
      p.pct = 100
      p.findings = num(d.findings)
      break
    }
    case "complete":
    case "cancelled":
    case "failed":
      s.state = ev.type
      s.message = ev.message ?? ""
      if (ev.type === "failed") s.error = ev.message ?? ""
      if (ev.type === "complete") s.overall = 100
      log(s, ev, ev.message ?? "")
      break
  }
}

/** Applies a batch of [index, event] pairs. An event is applied only when its index is the next one expected,
 *  so a replay that overlaps what is already shown (reconnect, StrictMode double socket) changes nothing.
 *  `end` has no index (-1): it carries the authoritative final state and the history id. */
export function applyBatch(prev: LiveState, batch: [number, ScanEvent][]): LiveState {
  if (!batch.length) return prev
  const s: LiveState = {
    ...prev,
    phases: prev.phases.map((p) => ({ ...p, errors: [...p.errors] })),
    tools: prev.tools.map((t) => ({ ...t })),
    findings: [...prev.findings],
    severity: { ...prev.severity },
    slot: { ...prev.slot },
    log: [...prev.log],
  }
  let changed = false
  for (const [index, ev] of batch) {
    if (ev.type === "end") {
      if (["complete", "cancelled", "failed"].includes(ev.state ?? "")) s.state = ev.state as ScanState
      s.historyId = num(ev.history_id)
      s.ended = true
      changed = true
    } else if (index === s.count) {
      apply(s, ev)
      s.count++
      changed = true
    }
  }
  return changed ? s : prev
}

export function countsOf(s: LiveState): Record<Severity, number> {
  const c: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 }
  for (const sev of Object.values(s.severity)) c[sev]++
  return c
}

export function worstOf(counts: Record<Severity, number>): Severity | null {
  return SEVERITIES.find((sev) => counts[sev] > 0) ?? null
}

/** Seconds since the scan started, and seconds left, as of `now` (ms). Elapsed advances locally between events;
 *  time left is recomputed from it with the backend's formula, so a stalled phase makes it grow, never reach 0. */
export function clock(s: LiveState, now: number): { elapsed: number; eta: number | null } {
  const running = s.state === "running" && !s.ended
  const elapsed = s.elapsed + (running && s.clockTs ? Math.max(0, now / 1000 - s.clockTs) : 0)
  const eta = running && s.overall > 3 && s.overall < 100 ? (elapsed * (100 - s.overall)) / s.overall : null
  return { elapsed, eta }
}

export function duration(seconds: number): string {
  const t = Math.max(0, Math.round(seconds))
  const h = Math.floor(t / 3600)
  const m = Math.floor((t % 3600) / 60)
  const sec = t % 60
  if (h) return `${h} h ${String(m).padStart(2, "0")} min`
  if (m) return `${m} min ${String(sec).padStart(2, "0")} s`
  return `${sec} s`
}

// The job id of the scan this tab last started or watched; kept for the tab only (no credentials in it).
const KEY = "sa-scan"

export function rememberScan(id: string): void {
  try {
    sessionStorage.setItem(KEY, id)
  } catch {
    /* storage blocked: the Scan screen then follows only a running scan */
  }
}

export function storedScan(): string {
  try {
    return sessionStorage.getItem(KEY) ?? ""
  } catch {
    return ""
  }
}

export function forgetScan(): void {
  try {
    sessionStorage.removeItem(KEY)
  } catch {
    /* nothing to forget */
  }
}
