import { AlertTriangle, ArrowLeft, Check, ChevronDown, Copy, Download, Filter, GitCompareArrows, Search, ShieldAlert, ShieldCheck, ShieldOff, TrendingUp, Wrench } from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom"
import { CompareView } from "@/components/CompareView"
import { FindingDetail, FindingDrawer } from "@/components/FindingDrawer"
import { ScanSwitcher } from "@/components/ScanSwitcher"
import { Dotted, Stamp, Tag } from "@/components/Tag"
import { TrendView } from "@/components/TrendView"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { api, ApiError, apiFile, saveBlob } from "@/lib/api"
import { buildCliCommandFromScan } from "@/lib/cliCommand"
import { comparable, isRepo, type ScanRow } from "@/lib/history"
import { duration, SEVERITIES, type Severity } from "@/lib/live"
import {
  applyFilters, brokenTools, certificateOf, countBySeverity, facet, fileNameFrom, filtersActive, groupFindings, NO_FILTERS, placeOf,
  sortFindings, SUPPRESS_WORD, TOOL_TAG, toolsOf, verdictOf,
  type Filters, type FindingFull, type GroupBy, type StoredScan, type Suppression, type ToolStatus,
} from "@/lib/results"
import type { ToolInfo } from "@/lib/scan"
import { SEV_BAR, SEV_INK, SEV_SOFT } from "@/lib/severity"
import { loadTools } from "@/lib/tools"
import { cn } from "@/lib/utils"
import { Empty, Page, useScreenHeading } from "@/pages/Placeholder"

type Loaded =
  | { kind: "loading" }
  | { kind: "ready"; scan: StoredScan }
  | { kind: "none" }
  | { kind: "missing" }
  | { kind: "error"; message: string }

function useStoredScan(param: string | null): { state: Loaded; retry: () => void; refresh: () => void; rev: number } {
  const [state, setState] = useState<Loaded>({ kind: "loading" })
  const [n, setN] = useState(0)
  const [rev, setRev] = useState(0)
  const mounted = useRef(true)
  const readyId = useRef<number | null>(null)
  readyId.current = state.kind === "ready" ? state.scan.id : null

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
    }
  }, [])

  useEffect(() => {
    let dead = false
    const set = (s: Loaded) => !dead && setState(s)
    setState({ kind: "loading" })
    const fail = (e: Error) => set({ kind: "error", message: e.message || "The local API did not answer." })
    const get = (id: number) =>
      api<StoredScan>(`/api/history/${id}`).then(
        (scan) => set({ kind: "ready", scan }),
        (e: Error) => (e instanceof ApiError && e.status === 404 ? set({ kind: "missing" }) : fail(e)),
      )
    if (param !== null) {
      if (!/^\d{1,9}$/.test(param)) set({ kind: "missing" })
      else get(Number(param))
    } else {
      api<{ id: number; finished: number | null }[]>("/api/history?limit=20").then((rows) => {
        const last = rows.find((r) => r.finished !== null)
        if (last) get(last.id)
        else set({ kind: "none" })
      }, fail)
    }
    return () => {
      dead = true
    }
  }, [param, n])

  const refresh = useCallback(() => {
    const id = readyId.current
    if (id === null) return
    setRev((r) => r + 1)
    api<StoredScan>(`/api/history/${id}`).then(
      (scan) => {
        if (mounted.current && readyId.current === id) setState({ kind: "ready", scan })
      },
      () => {},
    )
  }, [])

  return { state, retry: () => setN((x) => x + 1), refresh, rev }
}

function useHistoryRows(scanId: number | undefined, rev: number): ScanRow[] {
  const [rows, setRows] = useState<ScanRow[]>([])
  useEffect(() => {
    let dead = false
    api<ScanRow[]>("/api/history?limit=200").then(
      (r) => !dead && setRows(r),
      () => {},
    )
    return () => {
      dead = true
    }
  }, [scanId, rev])
  return rows
}

const SELECT =
  "h-9 min-w-0 rounded-md border border-line-strong bg-surface px-2.5 text-label font-medium text-paper transition-colors hover:border-field focus:border-primary"

const GROUPS: { id: GroupBy; label: string }[] = [
  { id: "fix", label: "Fix first" },
  { id: "severity", label: "Severity" },
  { id: "tool", label: "Tool" },
  { id: "owasp", label: "OWASP category" },
]

const EXPORTS: { fmt: string; label: string; desc: string; ext: string }[] = [
  { fmt: "html", label: "HTML report", desc: "Standalone interactive report", ext: "html" },
  { fmt: "pdf", label: "PDF", desc: "Print-ready summary document", ext: "pdf" },
  { fmt: "json", label: "JSON", desc: "Full structured findings payload", ext: "json" },
  { fmt: "sarif", label: "SARIF", desc: "GitHub / IDE static analysis format", ext: "sarif" },
  { fmt: "sbom", label: "CycloneDX SBOM", desc: "Dependency bill of materials", ext: "cdx.json" },
]

function SevTag({ s }: { s: Severity }) {
  return (
    <span className={cn("inline-block w-[4.5rem] rounded-sm px-1.5 py-0.5 text-center text-[10.5px] font-extrabold uppercase leading-tight tracking-[0.06em]", SEV_SOFT[s])}>
      {s}
    </span>
  )
}

function quickBadge(f: FindingFull): string {
  if (f.cvss_score !== null) return `CVSS ${f.cvss_score.toFixed(1)}`
  if (f.cve_ids?.[0]) return f.cve_ids[0]
  if (f.cwe_ids?.[0]) return f.cwe_ids[0]
  return toolsOf(f)[0] ?? ""
}

/** Priority spine finding row. */
function Row({
  f,
  n,
  selected = false,
  checked = false,
  showFixHint = false,
  onOpen,
  onToggleCheck,
}: {
  f: FindingFull
  n?: number
  selected?: boolean
  checked?: boolean
  showFixHint?: boolean
  onOpen: () => void
  onToggleCheck: (checked: boolean, range: boolean) => void
}) {
  const meta = quickBadge(f)
  const shiftRef = useRef(false)
  return (
    <div
      className={cn(
        "group relative flex w-full items-stretch border-b border-line transition-colors duration-100",
        selected ? "bg-select/85" : checked ? "bg-select/45" : "hover:bg-surface/65",
      )}
    >
      {selected && <span className="absolute inset-y-0 left-0 w-[3px] bg-primary" aria-hidden="true" />}
      <span className="flex shrink-0 items-center pl-3.5 pr-1">
        <Checkbox
          checked={checked}
          onClick={(e) => {
            shiftRef.current = e.shiftKey
          }}
          onChange={(e) => {
            onToggleCheck(e.target.checked, shiftRef.current)
            shiftRef.current = false
          }}
          aria-label={`Select finding ${f.title}`}
        />
      </span>
      <button
        type="button"
        data-finding-id={f.id}
        aria-selected={selected}
        onClick={onOpen}
        className={cn(
          "relative grid min-w-0 flex-1 cursor-pointer items-center gap-x-3 py-3 pl-1 pr-4 text-left",
          n === undefined ? "grid-cols-[4.5rem_1fr_auto]" : "grid-cols-[2rem_4.5rem_1fr_auto]",
        )}
      >
        {n !== undefined && (
          <span className={cn("font-mono text-label font-bold tabular-nums", selected ? "text-primary-ink" : "text-mute")}>
            {String(n).padStart(2, "0")}
          </span>
        )}
        <span className="justify-self-start">
          <SevTag s={f.severity} />
        </span>
        <span className="min-w-0">
          <span className="flex items-center gap-2">
            <span className="truncate font-semibold text-paper" title={f.title}>
              {f.title}
            </span>
            {f.known_exploited && (
              <span className="shrink-0 rounded-sm bg-danger px-1.5 py-0.5 text-[10px] font-extrabold uppercase tracking-wider text-danger-fg">
                KEV
              </span>
            )}
            {f.suppressed && <Tag tone="plain">{SUPPRESS_WORD[f.suppressed.status]}</Tag>}
          </span>
          <span className="mt-0.5 block truncate font-mono text-[11.5px] text-mute" title={placeOf(f)}>
            <Dotted items={[placeOf(f), toolsOf(f).join(", ")]} />
          </span>
          {showFixHint && f.remediation && (
            <span className="mt-1 block truncate text-[11.5px] text-paper/85">
              <span className="font-bold uppercase tracking-wider text-primary-ink">Fix </span>
              {f.remediation}
            </span>
          )}
        </span>
        {meta && <span className="hidden shrink-0 font-mono text-[11px] text-mute sm:inline">{meta}</span>}
      </button>
    </div>
  )
}

/** Interactive severity distribution panel with proportional segmented bar. */
function SeverityPanel({ counts, active, onToggle }: { counts: Record<Severity, number>; active: Severity[]; onToggle: (s: Severity) => void }) {
  const total = SEVERITIES.reduce((sum, s) => sum + counts[s], 0)
  return (
    <section aria-label="Filter by severity" className="sheet flex flex-col justify-between gap-2.5 px-4 py-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
        {SEVERITIES.map((s) => {
          const on = active.includes(s)
          return (
            <button
              key={s}
              type="button"
              aria-pressed={on}
              onClick={() => onToggle(s)}
              className={cn(
                "flex cursor-pointer items-baseline gap-1.5 rounded-md border px-2 py-1 transition-colors",
                on
                  ? "border-primary bg-select text-paper"
                  : "border-transparent hover:border-line-strong hover:bg-surface/70",
              )}
            >
              <span className={cn("text-[18px] font-extrabold leading-none tabular-nums", counts[s] ? SEV_INK[s] : "text-mute")}>
                {counts[s]}
              </span>
              <span className="text-[11px] font-bold uppercase tracking-[0.06em] text-mute">{s}</span>
            </button>
          )
        })}
      </div>
      <div className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full bg-surface" aria-hidden="true">
        {total === 0 ? (
          <div className="h-full w-full bg-safe/40" />
        ) : (
          SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
            <div key={s} className={cn("h-full transition-all duration-300", SEV_BAR[s])} style={{ width: `${(counts[s] / total) * 100}%` }} />
          ))
        )}
      </div>
    </section>
  )
}

/** Fixed-height scanner coverage pills; full details & install commands open in a clean dialog without shifting the workbench. */
function CoveragePanel({ tools }: { tools: ToolStatus[] }) {
  const [open, setOpen] = useState(false)
  const [hints, setHints] = useState<Record<string, ToolInfo["hint"]>>({})
  const anyMissing = tools.some((t) => t.status === "missing")

  useEffect(() => {
    if (!anyMissing || !open) return
    let dead = false
    loadTools().then(
      (list) => !dead && setHints(Object.fromEntries(list.map((t) => [t.name, t.hint]))),
      () => {},
    )
    return () => {
      dead = true
    }
  }, [anyMissing, open])

  const broken = brokenTools(tools)
  const skippedCount = tools.filter((t) => t.status === "skipped").length
  const applicable = tools.length - skippedCount
  const ranCount = tools.filter((t) => t.status === "ok").length
  const order = (t: ToolStatus) => (broken.includes(t) ? 0 : t.status === "ok" ? 1 : 2)
  const sorted = [...tools].sort((a, b) => order(a) - order(b) || a.tool.localeCompare(b.tool))

  return (
    <>
      <section aria-label="Scanner coverage" className="sheet flex flex-col justify-between gap-2 px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          <span className="caps">
            Scanner coverage ·{" "}
            <span className="text-paper tabular-nums">
              {ranCount} of {applicable} ran
            </span>
            {skippedCount > 0 && <span className="text-mute tabular-nums"> · {skippedCount} skipped</span>}
          </span>
          <div className="flex items-center gap-2">
            {broken.length > 0 ? (
              <span className="text-[11px] font-bold uppercase tracking-[0.06em] text-caution-ink tabular-nums">
                {broken.length} did not run
              </span>
            ) : (
              tools.length > 0 && <span className="text-[11px] font-bold uppercase tracking-[0.06em] text-safe-ink">Complete</span>
            )}
            {tools.length > 0 && (
              <button
                type="button"
                onClick={() => setOpen(true)}
                className="inline-flex cursor-pointer items-center gap-1 rounded px-2 py-0.5 text-[11px] font-semibold text-primary-ink hover:bg-surface"
              >
                <Wrench className="size-3" aria-hidden="true" />
                Inspect
              </button>
            )}
          </div>
        </div>

        {tools.length === 0 ? (
          <p className="text-label text-mute">Tool status was not recorded for this scan.</p>
        ) : (
          <ul className="flex flex-wrap gap-1.5">
            {sorted.map((t) => {
              const isOk = t.status === "ok"
              const isSkipped = t.status === "skipped"
              const isWarn = t.status === "failed" || t.status === "timeout"
              return (
                <li
                  key={t.tool}
                  title={t.detail || `${t.tool}: ${t.status}`}
                  className={cn(
                    "inline-flex items-center gap-1 rounded-sm border px-2 py-0.5 text-[11px] font-semibold",
                    isOk
                      ? "border-safe/30 bg-safe/12 text-safe-ink"
                      : isSkipped
                        ? "border-line-strong bg-surface/60 text-mute"
                        : isWarn
                          ? "border-danger/35 bg-danger/12 text-danger-ink"
                          : "border-caution/35 bg-caution/12 text-caution-ink",
                  )}
                >
                  {isOk ? (
                    <Check className="size-3" aria-hidden="true" />
                  ) : !isSkipped ? (
                    <AlertTriangle className="size-3" aria-hidden="true" />
                  ) : null}
                  <span>{t.tool}</span>
                  {!isOk && <span className="opacity-85">({(TOOL_TAG[t.status] ?? { word: t.status }).word.toLowerCase()})</span>}
                </li>
              )
            })}
          </ul>
        )}
      </section>

      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="w-[min(42rem,94vw)]">
          <div className="border-b border-line px-5 py-4">
            <DialogTitle>
              Scanner coverage ({ranCount} of {applicable} ran{skippedCount > 0 ? `, ${skippedCount} skipped` : ""})
            </DialogTitle>
            <DialogDescription className="mt-1">
              Every scanner scheduled for this scan and how it finished. Missing or failed scanners never read as clean.
            </DialogDescription>
          </div>
          <ul className="max-h-[60vh] divide-y divide-line overflow-y-auto">
            {sorted.map((t) => {
              const tag = TOOL_TAG[t.status] ?? { tone: "plain" as const, word: t.status }
              const hint = t.status === "missing" ? hints[t.tool] : undefined
              return (
                <li key={t.tool} className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-1 px-5 py-3 text-label sm:grid-cols-[9rem_6rem_1fr]">
                  <span className="truncate font-semibold text-paper">{t.tool}</span>
                  <span>
                    <Tag tone={tag.tone}>{tag.word}</Tag>
                  </span>
                  <span className="col-span-2 min-w-0 text-mute sm:col-span-1">
                    {t.status === "ok" && <span className="tabular-nums text-paper">{t.findings} found</span>}
                    {t.detail && <span className="block break-words">{t.detail}</span>}
                    {hint && (hint.command || hint.url) && (
                      <span className="mt-1 block">
                        Install: <code className="rounded bg-well px-1.5 py-0.5 text-primary-ink [overflow-wrap:anywhere]">{hint.command || hint.url}</code>
                      </span>
                    )}
                  </span>
                </li>
              )
            })}
          </ul>
          <div className="flex items-center justify-between gap-2 border-t border-line bg-well/50 px-5 py-3">
            {anyMissing ? (
              <Link to="/tools" className="text-label font-semibold text-primary-ink underline" onClick={() => setOpen(false)}>
                Manage scanners in Tools →
              </Link>
            ) : (
              <span />
            )}
            <Button variant="secondary" size="sm" onClick={() => setOpen(false)}>
              Close
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  )
}

/** Compact Export dropdown menu. */
function ExportMenu({ scan }: { scan: StoredScan }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState("")
  const [problem, setProblem] = useState<{ fmt: string; message: string } | null>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  // Syft reads the source folder. A GitHub scan's clone is deleted when the scan ends, so the item stays but says why it is off.
  const sbomOk = !!scan.source_path && !isRepo(scan.source_path)

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false)
    }
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false)
    }
    document.addEventListener("mousedown", onDown)
    document.addEventListener("keydown", onKey)
    return () => {
      document.removeEventListener("mousedown", onDown)
      document.removeEventListener("keydown", onKey)
    }
  }, [open])

  async function run(e: (typeof EXPORTS)[number]) {
    setBusy(e.fmt)
    setProblem(null)
    setOpen(false)
    try {
      const { blob, disposition } = await apiFile(`/api/history/${scan.id}/report.${e.fmt}`)
      await saveBlob(blob, fileNameFrom(disposition, `security-report-${scan.id}.${e.ext}`))
    } catch (err) {
      setProblem({ fmt: e.fmt, message: (err as Error).message || "The local API did not answer." })
    } finally {
      setBusy("")
    }
  }

  return (
    <div className="flex flex-col items-end gap-1">
      <div ref={wrapRef} className="relative">
        <Button
          variant="secondary"
          size="sm"
          aria-haspopup="menu"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          disabled={!!busy || scan.status === "running"}
        >
          <Download aria-hidden="true" />
          {busy ? `Exporting ${busy.toUpperCase()}…` : "Export"}
          <ChevronDown className={cn("size-3.5 transition-transform", open && "rotate-180")} aria-hidden="true" />
        </Button>
        {open && (
          <div
            role="menu"
            aria-label="Export report format"
            className="absolute right-0 top-full z-30 mt-1.5 w-60 overflow-hidden rounded-lg border border-line-strong bg-panel p-1 shadow-[0_14px_36px_rgba(3,7,18,0.55)]"
          >
            {EXPORTS.map((e) => {
              const off = e.fmt === "sbom" && !sbomOk
              return (
                <button
                  key={e.fmt}
                  type="button"
                  role="menuitem"
                  disabled={off}
                  onClick={() => run(e)}
                  className="flex w-full cursor-pointer flex-col rounded-md px-3 py-2 text-left transition-colors hover:bg-select disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-transparent"
                >
                  <span className="text-label font-semibold text-paper">{e.label}</span>
                  <span className="text-[11px] text-mute">{off ? "Needs a scan of a local folder, not a GitHub address" : e.desc}</span>
                </button>
              )
            })}
          </div>
        )}
      </div>
      {problem && (
        <p role="alert" className="text-label font-medium text-danger-ink">
          {EXPORTS.find((e) => e.fmt === problem.fmt)?.label} failed: {problem.message}
        </p>
      )}
    </div>
  )
}

const PAGE = 100
const parseNum = (raw: string | null) => (raw && /^\d{1,9}$/.test(raw) ? Number(raw) : null)

export default function Results() {
  const nav = useNavigate()
  const { id: routeId } = useParams<{ id?: string }>()
  const [params, setParams] = useSearchParams()
  const scanParam = routeId ?? params.get("scan")
  const tabParam = params.get("tab")
  const tab: "findings" | "compare" | "trends" = tabParam === "compare" ? "compare" : tabParam === "trends" ? "trends" : "findings"
  const againstParam = parseNum(params.get("against"))
  const h1 = useScreenHeading(tab === "compare" ? "Compare" : tab === "trends" ? "Trends" : "Scan")

  const { state, retry, refresh, rev } = useStoredScan(scanParam)
  const scan = state.kind === "ready" ? state.scan : null
  const rows = useHistoryRows(scan?.id, rev)

  const [filters, setFilters] = useState<Filters>(NO_FILTERS)
  const [by, setBy] = useState<GroupBy>("fix")
  const [limit, setLimit] = useState(PAGE)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [checkedIds, setCheckedIds] = useState<Set<string>>(() => new Set())
  const [bulkOpen, setBulkOpen] = useState(false)
  const [bulkStatus, setBulkStatus] = useState<Suppression["status"]>("false_positive")
  const [bulkReason, setBulkReason] = useState("")
  const [bulkDays, setBulkDays] = useState("")
  const [bulkBusy, setBulkBusy] = useState(false)
  const [bulkError, setBulkError] = useState("")
  const [copiedCli, setCopiedCli] = useState<"" | "yes" | "no">("")
  const listRef = useRef<HTMLDivElement>(null)
  const selectAllRef = useRef<HTMLInputElement>(null)
  const lastIndexRef = useRef<number | null>(null)

  useEffect(() => {
    setFilters(NO_FILTERS)
    setLimit(PAGE)
    setSelectedId(null)
    setDrawerOpen(false)
    setCheckedIds(new Set())
    setBulkOpen(false)
    setBulkError("")
    setCopiedCli("")
    lastIndexRef.current = null
  }, [scan?.id])
  useEffect(() => setLimit(PAGE), [filters, by])
  useEffect(() => {
    lastIndexRef.current = null
  }, [filters, by])

  const all = useMemo(() => scan?.findings ?? [], [scan])
  const counts = useMemo(() => countBySeverity(all), [all])
  const suppressedCount = useMemo(() => all.filter((f) => f.suppressed).length, [all])
  const exploitedCount = useMemo(() => all.filter((f) => f.known_exploited).length, [all])
  const shown = useMemo(() => applyFilters(all, filters), [all, filters])
  const groups = useMemo(() => groupFindings(shown, by), [shown, by])
  const openFindings = useMemo(() => all.filter((f) => !f.suppressed), [all])
  const fixNo = useMemo(() => new Map(sortFindings(openFindings).map((f, i) => [f.id, i + 1])), [openFindings])
  const tools = useMemo(() => facet(openFindings, "tool"), [openFindings])
  const owasp = useMemo(() => facet(openFindings, "owasp"), [openFindings])
  const baselineCount = useMemo(() => (scan ? comparable(rows, scan.id).length : 0), [rows, scan])

  const visibleFlat = useMemo(() => {
    const out: FindingFull[] = []
    let rem = limit
    for (const g of groups) {
      const slice = g.items.slice(0, Math.max(0, rem))
      out.push(...slice)
      rem -= slice.length
      if (rem <= 0) break
    }
    return out
  }, [groups, limit])

  const selectedCount = checkedIds.size
  const allVisibleSelected = shown.length > 0 && shown.every((f) => checkedIds.has(f.id))
  const someVisibleSelected = shown.some((f) => checkedIds.has(f.id)) && !allVisibleSelected

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someVisibleSelected
  }, [someVisibleSelected])

  const activeFinding = useMemo(() => {
    if (selectedId) {
      const exact = all.find((f) => f.id === selectedId)
      if (exact) return exact
    }
    return visibleFlat[0] ?? null
  }, [selectedId, all, visibleFlat])

  // Global j/k and ArrowDown/ArrowUp stepping (only in Findings mode; CompareView handles its own)
  useEffect(() => {
    if (tab !== "findings" || !visibleFlat.length) return
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return
      if (document.querySelector('[role="dialog"]')) return
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "j" && e.key !== "k") return
      e.preventDefault()
      const idx = activeFinding ? visibleFlat.findIndex((f) => f.id === activeFinding.id) : -1
      const down = e.key === "ArrowDown" || e.key === "j"
      const nextIdx = down ? Math.min(visibleFlat.length - 1, idx + 1) : Math.max(0, idx - 1)
      const next = visibleFlat[nextIdx]
      if (next) {
        setSelectedId(next.id)
        const el = listRef.current?.querySelector<HTMLElement>(`[data-finding-id="${CSS.escape(next.id)}"]`)
        el?.scrollIntoView({ block: "nearest" })
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [tab, visibleFlat, activeFinding])

  const closeDrawer = useCallback(() => setDrawerOpen(false), [])

  const setMode = useCallback(
    (next: "findings" | "compare" | "trends") => {
      const p = new URLSearchParams(params)
      if (next === "compare") {
        p.set("tab", "compare")
      } else if (next === "trends") {
        p.set("tab", "trends")
        p.delete("against")
      } else {
        p.delete("tab")
        p.delete("against")
      }
      setParams(p, { replace: true })
    },
    [params, setParams],
  )

  const setAgainst = useCallback(
    (againstId: number) => {
      const p = new URLSearchParams(params)
      p.set("tab", "compare")
      p.set("against", String(againstId))
      setParams(p, { replace: true })
    },
    [params, setParams],
  )

  const openFinding = (f: FindingFull) => {
    setSelectedId(f.id)
    if (typeof window !== "undefined" && !window.matchMedia("(min-width: 1280px)").matches) {
      setDrawerOpen(true)
    }
  }

  const clearSelection = useCallback(() => {
    setCheckedIds(new Set())
    lastIndexRef.current = null
  }, [])

  const toggleChecked = useCallback(
    (id: string, nextChecked: boolean, range: boolean) => {
      const index = visibleFlat.findIndex((f) => f.id === id)
      const anchor = lastIndexRef.current
      setCheckedIds((prev) => {
        const next = new Set(prev)
        if (range && anchor !== null && index >= 0 && anchor >= 0 && anchor < visibleFlat.length) {
          const [a, b] = anchor < index ? [anchor, index] : [index, anchor]
          for (let i = a; i <= b; i++) {
            if (nextChecked) next.add(visibleFlat[i].id)
            else next.delete(visibleFlat[i].id)
          }
        } else if (nextChecked) {
          next.add(id)
        } else {
          next.delete(id)
        }
        return next
      })
      if (index >= 0) lastIndexRef.current = index
    },
    [visibleFlat],
  )

  const toggleAllVisible = (checked: boolean) => {
    setCheckedIds((prev) => {
      const next = new Set(prev)
      for (const f of shown) {
        if (checked) next.add(f.id)
        else next.delete(f.id)
      }
      return next
    })
    lastIndexRef.current = null
  }

  const openBulk = () => {
    setBulkStatus("false_positive")
    setBulkReason("")
    setBulkDays("")
    setBulkError("")
    setBulkOpen(true)
  }

  const lead = "Release gate verdict, scanner coverage, findings triage, and regression comparison."
  if (state.kind === "loading")
    return (
      <Page title="Scans" lead={lead}>
        <Empty title="Loading scan" kind="busy">Reading the scan from local history…</Empty>
      </Page>
    )
  if (state.kind === "error")
    return (
      <Page title="Scans" lead={lead}>
        <Empty title="This scan could not be loaded" kind="problem">
          {state.message}{" "}
          <button type="button" onClick={retry} className="font-semibold text-primary-ink underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (state.kind === "missing")
    return (
      <Page title="Scans" lead={lead}>
        <Empty title="That scan is not in your archive">
          It may have been deleted. Pick another one in{" "}
          <Link to="/scans" className="font-semibold text-primary-ink underline">
            Scans
          </Link>
          .
        </Empty>
      </Page>
    )
  if (state.kind === "none" || !scan)
    return (
      <Page title="Scans" lead={lead}>
        <Empty title="No scans to show yet">
          Start a scan from{" "}
          <Link to="/new" className="font-semibold text-primary-ink underline">
            New scan
          </Link>
          , or import a SARIF file in{" "}
          <Link to="/scans" className="font-semibold text-primary-ink underline">
            Scans
          </Link>
          .
        </Empty>
      </Page>
    )

  const verdict = verdictOf(scan.status, counts, scan.tools, suppressedCount)
  const cert = certificateOf(scan.status, counts, scan.tools)
  const took = scan.finished ? duration(scan.finished - scan.started) : ""
  const active = filtersActive(filters)
  let budget = limit
  const patch = (p: Partial<Filters>) => setFilters((f) => ({ ...f, ...p }))
  const toggleSeverity = (s: Severity) =>
    patch({ severities: filters.severities.includes(s) ? filters.severities.filter((x) => x !== s) : [...filters.severities, s] })

  const cliCommand = buildCliCommandFromScan(scan)
  const isImportedScan = scan.profile.toLowerCase() === "imported" || /^imported\s*:/i.test(scan.source_path.trim())
  const hasRealCliTarget = scan.target_url.trim() !== "" || (scan.source_path.trim() !== "" && !/^imported\s*:/i.test(scan.source_path.trim()))
  const showCli = !isImportedScan || hasRealCliTarget
  const excludePatterns = scan.exclude_paths ?? []
  const excludedCount = scan.excluded_count ?? 0
  const showExclusions = excludePatterns.length > 0 || excludedCount > 0

  function copyCli() {
    navigator.clipboard.writeText(cliCommand).then(
      () => {
        setCopiedCli("yes")
        window.setTimeout(() => setCopiedCli(""), 2000)
      },
      () => {
        setCopiedCli("no")
        window.setTimeout(() => setCopiedCli(""), 3000)
      },
    )
  }

  async function submitBulk() {
    if (bulkBusy || !bulkReason.trim() || selectedCount === 0) return
    setBulkBusy(true)
    setBulkError("")
    try {
      await api<{ suppressed: number }>(`/api/history/${scan!.id}/findings/suppress-bulk`, {
        method: "POST",
        body: JSON.stringify({
          finding_ids: [...checkedIds],
          status: bulkStatus,
          reason: bulkReason.trim(),
          expires_days: bulkDays ? Number(bulkDays) : null,
        }),
      })
      setBulkOpen(false)
      clearSelection()
      refresh()
    } catch (e) {
      setBulkError(e instanceof Error && e.message ? e.message : "The local API did not answer.")
    } finally {
      setBulkBusy(false)
    }
  }

  return (
    <div className="flex min-h-full flex-col xl:h-full xl:overflow-hidden">
      {/* Pinned Scan Detail Header */}
      <header className="shrink-0 border-b border-line bg-panel px-4 py-3 sm:px-6">
        <div className="mx-auto grid w-full max-w-[1680px] gap-2">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex min-w-0 flex-wrap items-center gap-2.5">
              <Link
                to="/scans"
                className="inline-flex items-center gap-1 rounded-md px-2 py-1 text-label font-semibold text-mute transition-colors hover:bg-surface hover:text-paper"
              >
                <ArrowLeft className="size-3.5" aria-hidden="true" />
                All scans
              </Link>
              <span className="h-4 w-px bg-line-strong" aria-hidden="true" />
              <Stamp tone={cert.tone}>{cert.stamp}</Stamp>
              <h1 ref={h1} tabIndex={-1} className="min-w-0 max-w-full focus:outline-none">
                <ScanSwitcher
                  scan={scan}
                  rows={rows}
                  onSelect={(row) => {
                    if (row.status === "running") {
                      nav("/scan")
                    } else {
                      nav(`/scans/${row.id}`)
                    }
                  }}
                />
              </h1>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              {/* Segmented Findings | Compare Mode Toggle */}
              <div
                role="tablist"
                aria-label="Scan view mode"
                className="inline-flex items-center rounded-md border border-line-strong bg-well p-0.5"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "findings"}
                  onClick={() => setMode("findings")}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1.5 rounded px-2.5 py-1 text-label font-semibold transition-colors",
                    tab === "findings" ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
                  )}
                >
                  <ShieldAlert className="size-3.5" aria-hidden="true" />
                  Findings
                  <span className="font-mono text-[11px] tabular-nums opacity-85">{openFindings.length}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "compare"}
                  onClick={() => setMode("compare")}
                  title={baselineCount > 0 ? `Compare against ${baselineCount} earlier ${baselineCount === 1 ? "run" : "runs"}` : "No earlier baseline scan for this target yet"}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1.5 rounded px-2.5 py-1 text-label font-semibold transition-colors",
                    tab === "compare" ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
                  )}
                >
                  <GitCompareArrows className="size-3.5" aria-hidden="true" />
                  Compare
                  {baselineCount > 0 && (
                    <span className="font-mono text-[11px] tabular-nums opacity-85">{baselineCount}</span>
                  )}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={tab === "trends"}
                  onClick={() => setMode("trends")}
                  title={scan.project_id ? "Posture trends across scans of this saved project" : "Posture trends across complete scans of this target"}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1.5 rounded px-2.5 py-1 text-label font-semibold transition-colors",
                    tab === "trends" ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
                  )}
                >
                  <TrendingUp className="size-3.5" aria-hidden="true" />
                  Trends
                </button>
              </div>

              {showCli && (
                <Button type="button" variant="secondary" size="sm" onClick={copyCli} title={cliCommand}>
                  {copiedCli === "yes" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
                  {copiedCli === "yes" ? "Copied CLI" : "Copy CLI"}
                </Button>
              )}
              {copiedCli === "no" && (
                <span role="status" className="text-label font-medium text-danger-ink">
                  Copy failed
                </span>
              )}

              <ExportMenu scan={scan} />
            </div>
          </div>

          <div className="min-w-0">
            <p className="text-label text-mute">
              <Dotted
                items={[
                  <span key="p" className="capitalize text-paper">{scan.profile} profile</span>,
                  new Date(scan.started * 1000).toLocaleString(),
                  took,
                  <span key="v" className="font-medium text-paper">{cert.line}</span>,
                  verdict.text && cert.stamp !== "IN PROGRESS" ? verdict.text : null,
                ]}
              />
            </p>
            {(scan.target_url && scan.source_path) || showExclusions ? (
              <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                {scan.target_url && scan.source_path && (
                  <p className="font-mono text-[11.5px] text-mute">
                    {isRepo(scan.source_path) ? "Repository" : "Source"}: {scan.source_path}
                  </p>
                )}
                {showExclusions && (
                  <span
                    title={[
                      excludePatterns.length
                        ? `Excluded path patterns:\n${excludePatterns.join("\n")}`
                        : "Path exclusions were configured for this scan.",
                      excludedCount > 0
                        ? `${excludedCount} ${excludedCount === 1 ? "finding was" : "findings were"} filtered out by path exclusions.`
                        : "",
                    ]
                      .filter(Boolean)
                      .join("\n\n")}
                    className="inline-flex items-center gap-1 rounded-sm border border-line-strong bg-surface/70 px-1.5 py-0.5 text-[11px] font-semibold text-mute tabular-nums"
                  >
                    <Filter className="size-3" aria-hidden="true" />
                    {excludePatterns.length > 0
                      ? `${excludePatterns.length} path ${excludePatterns.length === 1 ? "pattern" : "patterns"} excluded`
                      : "Path exclusions active"}
                    {excludedCount > 0 && <span>· {excludedCount} filtered</span>}
                  </span>
                )}
              </div>
            ) : null}
          </div>
        </div>
      </header>

      {tab === "compare" ? (
        <CompareView
          scan={scan}
          rows={rows}
          againstId={againstParam}
          onChangeAgainst={setAgainst}
          onSwitchToFindings={() => setMode("findings")}
          onScanMutated={refresh}
        />
      ) : tab === "trends" ? (
        <TrendView
          scanId={scan.id}
          projectId={scan.project_id ?? null}
          targetUrl={scan.target_url}
          sourcePath={scan.source_path}
        />
      ) : (
        <>
          {/* Fixed-Height Dual Telemetry Strip */}
          <div className="shrink-0 border-b border-line bg-ground px-4 py-3 sm:px-6">
            <div className="mx-auto grid w-full max-w-[1680px] gap-3 lg:grid-cols-2">
              <SeverityPanel counts={counts} active={filters.severities} onToggle={toggleSeverity} />
              <CoveragePanel tools={scan.tools ?? []} />
            </div>
          </div>

          {/* True Locked-Viewport Split-Pane Workbench */}
          <div className="mx-auto flex min-h-0 w-full max-w-[1680px] flex-1 flex-col">
            {all.length === 0 ? (
              <div className="p-6">
                <Empty title={scan.status === "failed" ? "Nothing was kept" : scan.status === "running" ? "Findings are stored when the scan ends" : "No findings in this scan"}>
                  {scan.status === "running" ? (
                    <>
                      Watch them arrive on{" "}
                      <Link to="/scan" className="font-semibold text-primary-ink underline">
                        Live scan
                      </Link>
                      .
                    </>
                  ) : scan.status === "failed"
                    ? "A failed scan does not store findings."
                    : brokenTools(scan.tools).length
                      ? "Nothing was reported by the tools that ran. Some tools did not run; check Scanner coverage above."
                      : "Nothing was reported by the tools that ran."}
                </Empty>
              </div>
            ) : (
              <div className="grid min-h-0 flex-1 xl:grid-cols-2">
                {/* Left Pane: Fixed Filter Toolbar + Independently Scrollable Priority Spine */}
                <div className="flex min-h-0 min-w-0 flex-col border-line xl:border-r">
                  <div className="shrink-0 grid gap-2 border-b border-line bg-panel px-4 py-2.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <div className="relative min-w-[12rem] flex-1">
                        <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-mute" aria-hidden="true" />
                        <Input
                          id="q"
                          type="search"
                          aria-label="Filter findings"
                          value={filters.query}
                          onChange={(e) => patch({ query: e.target.value })}
                          placeholder="Filter by title, CWE, file, endpoint…"
                          className="pl-8"
                        />
                      </div>
                      <select id="by" aria-label="Group by" className={SELECT} value={by} onChange={(e) => setBy(e.target.value as GroupBy)}>
                        {GROUPS.map((g) => (
                          <option key={g.id} value={g.id}>
                            Group: {g.label}
                          </option>
                        ))}
                      </select>
                      <select id="tool" aria-label="Tool filter" className={SELECT} value={filters.tool} onChange={(e) => patch({ tool: e.target.value })}>
                        <option value="">All tools</option>
                        {tools.map((t) => (
                          <option key={t.value} value={t.value}>
                            {t.value} ({t.count})
                          </option>
                        ))}
                      </select>
                      {owasp.length > 0 && (
                        <select
                          id="owasp"
                          aria-label="OWASP category filter"
                          className={cn(SELECT, "max-w-[12rem]")}
                          value={filters.owasp}
                          onChange={(e) => patch({ owasp: e.target.value })}
                        >
                          <option value="">All OWASP</option>
                          {owasp.map((t) => (
                            <option key={t.value} value={t.value}>
                              {t.value} ({t.count})
                            </option>
                          ))}
                        </select>
                      )}
                    </div>

                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-label text-mute tabular-nums" aria-live="polite">
                      {shown.length > 0 && (
                        <label className="inline-flex cursor-pointer items-center gap-1.5 font-semibold text-paper">
                          <Checkbox
                            ref={selectAllRef}
                            checked={allVisibleSelected}
                            onChange={(e) => toggleAllVisible(e.target.checked)}
                            aria-label="Select all visible findings"
                          />
                          Select all visible
                        </label>
                      )}
                      <span>
                        Showing <strong className="text-paper">{shown.length}</strong> of {filters.showSuppressed ? all.length : openFindings.length}
                      </span>
                      {suppressedCount > 0 && (
                        <button
                          type="button"
                          aria-pressed={filters.showSuppressed}
                          onClick={() => patch({ showSuppressed: !filters.showSuppressed })}
                          className="cursor-pointer font-semibold text-primary-ink hover:underline"
                        >
                          {filters.showSuppressed ? "Hide" : "Show"} {suppressedCount} suppressed
                        </button>
                      )}
                      {exploitedCount > 0 && (
                        <button
                          type="button"
                          aria-pressed={filters.exploited}
                          onClick={() => patch({ exploited: !filters.exploited })}
                          className="cursor-pointer font-semibold text-danger-ink hover:underline"
                        >
                          {filters.exploited ? "Show all" : `Only ${exploitedCount} CISA KEV`}
                        </button>
                      )}
                      {active && (
                        <button type="button" onClick={() => setFilters(NO_FILTERS)} className="cursor-pointer font-semibold text-paper underline">
                          Clear filters
                        </button>
                      )}
                      <span className="ml-auto hidden text-[11px] text-mute xl:inline">↑ / ↓ or J / K to step</span>
                    </div>
                  </div>

                  {selectedCount > 0 && (
                    <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-primary/40 bg-select/75 px-4 py-2">
                      <p role="status" aria-live="polite" className="text-label font-semibold text-paper tabular-nums">
                        {selectedCount} selected
                        <span className="ml-2 hidden font-normal text-mute sm:inline">Shift+Click selects a range.</span>
                      </p>
                      <div className="flex items-center gap-1.5">
                        <Button type="button" variant="secondary" size="sm" onClick={openBulk}>
                          <ShieldOff aria-hidden="true" />
                          Suppress selected
                        </Button>
                        <Button type="button" variant="ghost" size="sm" onClick={clearSelection}>
                          Clear
                        </Button>
                      </div>
                    </div>
                  )}

                  <div ref={listRef} className="min-h-0 flex-1 xl:overflow-y-auto">
                    {shown.length === 0 ? (
                      <div className="p-5">
                        {openFindings.length === 0 && !filters.showSuppressed ? (
                          <Empty title="Every finding is suppressed">
                            Suppressed is not fixed. Use “Show {suppressedCount} suppressed” above to review or undo them.
                          </Empty>
                        ) : (
                          <Empty title="No finding matches these filters">Widen the search or clear the filters.</Empty>
                        )}
                      </div>
                    ) : (
                      <>
                        {groups.map((g) => {
                          const items = g.items.slice(0, Math.max(0, budget))
                          budget -= items.length
                          if (!items.length) return null
                          return (
                            <section key={g.key} aria-label={g.title}>
                              <div className="sticky top-0 z-[5] flex items-center justify-between border-b border-line bg-ground/95 px-4 py-1.5 backdrop-blur-xs">
                                <h2 className="caps text-paper">{g.title}</h2>
                                <span className="font-mono text-[11px] font-bold text-mute tabular-nums">{g.items.length}</span>
                              </div>
                              <ul>
                                {items.map((f) => (
                                  <li key={f.id}>
                                    <Row
                                      f={f}
                                      n={fixNo.get(f.id)}
                                      selected={activeFinding?.id === f.id}
                                      checked={checkedIds.has(f.id)}
                                      showFixHint={by === "fix" && g.key === "fix"}
                                      onOpen={() => openFinding(f)}
                                      onToggleCheck={(nextChecked, range) => toggleChecked(f.id, nextChecked, range)}
                                    />
                                  </li>
                                ))}
                              </ul>
                            </section>
                          )
                        })}
                        {groups.reduce((n, g) => n + g.items.length, 0) > limit && (
                          <div className="p-4">
                            <Button variant="secondary" onClick={() => setLimit((l) => l + PAGE)}>
                              Show {PAGE} more
                            </Button>
                          </div>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {/* Right Pane (xl+): Independently Scrollable Full-Height Docked Inspector */}
                <aside aria-label="Finding inspector" className="hidden min-h-0 bg-panel xl:flex xl:flex-col xl:overflow-y-auto">
                  {activeFinding ? (
                    <FindingDetail finding={activeFinding} fixNumber={fixNo.get(activeFinding.id)} scanId={scan.id} onChanged={refresh} />
                  ) : (
                    <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-16 text-center text-mute">
                      <ShieldCheck className="size-8 text-safe-ink" aria-hidden="true" />
                      <p className="font-semibold text-paper">Select a finding to inspect</p>
                      <p className="max-w-[32ch] text-label">Remediation advice, AI fix prompt, raw evidence, and suppression controls appear here.</p>
                    </div>
                  )}
                </aside>
              </div>
            )}
          </div>

          {/* Narrow-viewport Slide-over Drawer */}
          <FindingDrawer
            finding={drawerOpen ? activeFinding : null}
            fixNumber={activeFinding ? fixNo.get(activeFinding.id) : undefined}
            scanId={scan.id}
            onChanged={refresh}
            onClose={closeDrawer}
          />
        </>
      )}

      <Dialog
        open={bulkOpen}
        onOpenChange={(open) => {
          if (!bulkBusy) setBulkOpen(open)
        }}
      >
        <DialogContent className="p-5">
          <DialogTitle>
            Suppress {selectedCount} {selectedCount === 1 ? "finding" : "findings"}
          </DialogTitle>
          <DialogDescription className="mt-2 text-label">
            Suppressed findings stay in history but are hidden from counts, reports, and Compare for this target. Pick a reason and optional expiry.
          </DialogDescription>
          <form
            className="mt-4 grid gap-3"
            onSubmit={(e) => {
              e.preventDefault()
              void submitBulk()
            }}
          >
            <fieldset className="grid gap-1">
              <legend className="text-label font-semibold text-paper">Why</legend>
              {(["false_positive", "accepted"] as const).map((k) => (
                <label key={k} className="flex min-h-9 cursor-pointer items-center gap-2.5 text-label">
                  <input
                    type="radio"
                    name="bulk-suppress-status"
                    checked={bulkStatus === k}
                    onChange={() => setBulkStatus(k)}
                    className="size-4 accent-[var(--primary)]"
                  />
                  <span>{SUPPRESS_WORD[k]}</span>
                </label>
              ))}
            </fieldset>
            <div className="grid gap-1">
              <label htmlFor="bulk-suppress-reason" className="text-label font-semibold text-paper">
                Reason (required)
              </label>
              <textarea
                id="bulk-suppress-reason"
                className="min-h-20 w-full min-w-0 rounded-md border border-line-strong bg-well px-3 py-2 text-body text-paper placeholder:text-mute/80 transition-colors hover:border-field focus:border-primary"
                value={bulkReason}
                maxLength={500}
                onChange={(e) => setBulkReason(e.target.value)}
                placeholder="For example: test fixture, not reachable from the internet, fix planned for next release"
              />
            </div>
            <div className="grid gap-1">
              <label htmlFor="bulk-suppress-days" className="text-label font-semibold text-paper">
                Expires
              </label>
              <select id="bulk-suppress-days" className={cn(SELECT, "w-full")} value={bulkDays} onChange={(e) => setBulkDays(e.target.value)}>
                <option value="">Never (until undone)</option>
                <option value="30">In 30 days</option>
                <option value="90">In 90 days</option>
                <option value="180">In 180 days</option>
              </select>
            </div>
            {bulkError && (
              <p role="alert" className="text-label font-medium text-danger-ink">
                {bulkError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" disabled={bulkBusy} onClick={() => setBulkOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={bulkBusy || !bulkReason.trim() || selectedCount === 0}>
                {bulkBusy ? "Suppressing…" : `Suppress ${selectedCount}`}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  )
}
