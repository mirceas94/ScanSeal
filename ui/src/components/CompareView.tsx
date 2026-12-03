import { AlertTriangle, ArrowRight, GitCompareArrows, Search, ShieldCheck } from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Link } from "react-router-dom"
import { FindingDetail, FindingDrawer } from "@/components/FindingDrawer"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api, ApiError } from "@/lib/api"
import {
  buildDiffItems,
  comparable,
  compareVerdict,
  coverageLost,
  diffCounts,
  filterDiffItems,
  fixedTrusted,
  type Diff,
  type DiffItem,
  type DiffKind,
  type ScanRow,
} from "@/lib/history"
import { SEVERITIES, type Severity } from "@/lib/live"
import { placeOf, rank, SUPPRESS_WORD, toolsOf, type FindingFull, type StoredScan } from "@/lib/results"
import { SEV_INK, SEV_SOFT } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty } from "@/pages/Placeholder"

const when = (s: number) => new Date(s * 1000).toLocaleString().replace(/ (AM|PM)$/, "\u00a0$1")

const SEV_SHORT: Record<Severity, string> = {
  Critical: "CRIT",
  High: "HIGH",
  Medium: "MED",
  Low: "LOW",
  Info: "INFO",
}

function quickBadge(f: FindingFull): string {
  if (f.cvss_score !== null) return `CVSS ${f.cvss_score.toFixed(1)}`
  if (f.cve_ids?.[0]) return f.cve_ids[0]
  if (f.cwe_ids?.[0]) return f.cwe_ids[0]
  return toolsOf(f)[0] ?? ""
}

function DiffBadge({ item, trusted }: { item: DiffItem; trusted: boolean }) {
  if (item.kind === "new") {
    return (
      <span className="inline-flex w-[4.75rem] items-center justify-center rounded-sm border border-danger/35 bg-danger/15 px-1.5 py-0.5 text-[10px] font-extrabold uppercase tracking-[0.06em] text-danger-ink sm:w-[5.25rem]">
        + New
      </span>
    )
  }
  if (item.kind === "fixed") {
    return (
      <span
        className={cn(
          "inline-flex w-[4.75rem] items-center justify-center rounded-sm border px-1.5 py-0.5 text-[10px] font-extrabold uppercase tracking-[0.06em] sm:w-[5.25rem]",
          trusted
            ? "border-safe/35 bg-safe/15 text-safe-ink"
            : "border-caution/35 bg-caution/15 text-caution-ink",
        )}
      >
        {trusted ? "− Fixed" : "− Gone"}
      </span>
    )
  }
  if (item.kind === "changed" && item.fromSeverity && item.toSeverity) {
    const worse = rank(item.toSeverity) < rank(item.fromSeverity)
    return (
      <span
        className={cn(
          "inline-flex w-[4.75rem] items-center justify-center gap-0.5 rounded-sm border px-1 py-0.5 text-[9.5px] font-extrabold uppercase tracking-[0.04em] sm:w-[5.25rem]",
          worse
            ? "border-caution/40 bg-caution/15 text-caution-ink"
            : "border-safe/35 bg-safe/15 text-safe-ink",
        )}
        title={`Severity changed from ${item.fromSeverity} to ${item.toSeverity}`}
      >
        <span>{SEV_SHORT[item.fromSeverity]}</span>
        <ArrowRight className="size-2.5 shrink-0" aria-hidden="true" />
        <span>{SEV_SHORT[item.toSeverity]}</span>
      </span>
    )
  }
  return (
    <span className="inline-flex w-[4.75rem] items-center justify-center rounded-sm border border-line-strong bg-surface/70 px-1.5 py-0.5 text-[10px] font-bold uppercase tracking-[0.06em] text-mute sm:w-[5.25rem]">
      Same
    </span>
  )
}

function DiffBanner({
  item,
  newId,
  oldId,
  trusted,
}: {
  item: DiffItem
  newId: number
  oldId: number
  trusted: boolean
}) {
  if (item.kind === "new") {
    return (
      <div className="flex flex-wrap items-center gap-2 border-b border-danger/25 bg-danger/10 px-5 py-2.5 text-label text-danger-ink">
        <span className="font-extrabold uppercase tracking-[0.06em]">+ New finding</span>
        <span className="text-paper/90">
          Appeared in <span className="font-mono font-semibold">#{newId}</span> — not present in baseline{" "}
          <span className="font-mono font-semibold">#{oldId}</span>.
        </span>
      </div>
    )
  }
  if (item.kind === "fixed") {
    return (
      <div
        className={cn(
          "flex flex-wrap items-center gap-2 border-b px-5 py-2.5 text-label",
          trusted ? "border-safe/25 bg-safe/10 text-safe-ink" : "border-caution/25 bg-caution/10 text-caution-ink",
        )}
      >
        <span className="font-extrabold uppercase tracking-[0.06em]">{trusted ? "− Fixed" : "− Gone"}</span>
        <span className="text-paper/90">
          {trusted
            ? `No longer reported in #${newId}. Viewing snapshot from baseline #${oldId}.`
            : `Not reported in #${newId}, though coverage was incomplete. Viewing snapshot from baseline #${oldId}.`}
        </span>
      </div>
    )
  }
  if (item.kind === "changed" && item.fromSeverity && item.toSeverity) {
    const worse = rank(item.toSeverity) < rank(item.fromSeverity)
    return (
      <div
        className={cn(
          "flex flex-wrap items-center gap-2 border-b px-5 py-2.5 text-label",
          worse ? "border-caution/30 bg-caution/10 text-caution-ink" : "border-safe/25 bg-safe/10 text-safe-ink",
        )}
      >
        <span className="font-extrabold uppercase tracking-[0.06em]">{worse ? "Escalated" : "Reduced"}</span>
        <span className="inline-flex items-center gap-1.5 text-paper">
          <span className={cn("rounded-sm px-1.5 py-0.5 text-[10.5px] font-extrabold uppercase", SEV_SOFT[item.fromSeverity])}>
            {item.fromSeverity}
          </span>
          <ArrowRight className="size-3.5 text-mute" aria-hidden="true" />
          <span className={cn("rounded-sm px-1.5 py-0.5 text-[10.5px] font-extrabold uppercase", SEV_SOFT[item.toSeverity])}>
            {item.toSeverity}
          </span>
          <span className="text-mute">
            between <span className="font-mono text-paper">#{oldId}</span> and <span className="font-mono text-paper">#{newId}</span>
          </span>
        </span>
      </div>
    )
  }
  return (
    <div className="flex flex-wrap items-center gap-2 border-b border-line bg-well/70 px-5 py-2.5 text-label text-mute">
      <span className="font-bold uppercase tracking-[0.06em] text-paper">Unchanged</span>
      <span>
        Present in both baseline <span className="font-mono text-paper">#{oldId}</span> and <span className="font-mono text-paper">#{newId}</span>.
      </span>
    </div>
  )
}

function itemKey(item: DiffItem): string {
  return `${item.kind}:${item.finding.id}`
}

function DiffRow({
  item,
  trusted,
  selected,
  onOpen,
}: {
  item: DiffItem
  trusted: boolean
  selected: boolean
  onOpen: () => void
}) {
  const f = item.finding
  const meta = quickBadge(f)
  return (
    <button
      type="button"
      data-diff-key={itemKey(item)}
      aria-selected={selected}
      onClick={onOpen}
      className={cn(
        "group relative grid w-full cursor-pointer grid-cols-[4.75rem_4.25rem_1fr_auto] items-center gap-x-2 border-b border-line px-3.5 py-3 text-left transition-colors duration-100 sm:grid-cols-[5.25rem_4.5rem_1fr_auto] sm:gap-x-2.5 sm:px-4",
        selected ? "bg-select/85" : "hover:bg-surface/65",
        item.kind === "unchanged" && !selected && "opacity-85 hover:opacity-100",
      )}
    >
      {selected && <span className="absolute inset-y-0 left-0 w-[3px] bg-primary" aria-hidden="true" />}
      <span className="justify-self-start">
        <DiffBadge item={item} trusted={trusted} />
      </span>
      <span className="justify-self-start">
        <span
          className={cn(
            "inline-block w-[4.25rem] rounded-sm px-1.5 py-0.5 text-center text-[10.5px] font-extrabold uppercase leading-tight tracking-[0.06em] sm:w-[4.5rem]",
            SEV_SOFT[f.severity],
          )}
        >
          {f.severity}
        </span>
      </span>
      <span className="min-w-0">
        <span className="flex items-center gap-2">
          <span className={cn("truncate font-semibold text-paper", item.kind === "fixed" && trusted && "line-through decoration-safe-ink/60")} title={f.title}>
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
      </span>
      {meta && <span className="hidden shrink-0 font-mono text-[11px] text-mute sm:inline">{meta}</span>}
    </button>
  )
}

export function CompareView({
  scan,
  rows,
  againstId,
  onChangeAgainst,
  onSwitchToFindings,
  onScanMutated,
}: {
  scan: StoredScan
  rows: ScanRow[]
  againstId: number | null
  onChangeAgainst: (id: number) => void
  onSwitchToFindings: () => void
  onScanMutated: () => void
}) {
  const options = useMemo(() => comparable(rows, scan.id), [rows, scan.id])
  const oldId = againstId !== null && options.some((o) => o.id === againstId) ? againstId : (options[0]?.id ?? null)
  const older = useMemo(() => (oldId !== null ? rows.find((r) => r.id === oldId) ?? null : null), [rows, oldId])

  const [diff, setDiff] = useState<Diff | null>(null)
  const [error, setError] = useState("")
  const [reloads, setReloads] = useState(0)

  const [kindFilter, setKindFilter] = useState<"all" | DiffKind>("all")
  const [severities, setSeverities] = useState<Severity[]>([])
  const [query, setQuery] = useState("")
  const [selectedKey, setSelectedKey] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const listRef = useRef<HTMLDivElement>(null)

  const closeDrawer = useCallback(() => setDrawerOpen(false), [])

  const onMutated = useCallback(() => {
    setSelectedKey(null)
    setDrawerOpen(false)
    setReloads((n) => n + 1)
    onScanMutated()
  }, [onScanMutated])

  useEffect(() => {
    setKindFilter("all")
    setSeverities([])
    setQuery("")
    setSelectedKey(null)
    setDrawerOpen(false)
  }, [scan.id, oldId])

  useEffect(() => {
    if (oldId === null) {
      setDiff(null)
      setError("")
      return
    }
    let dead = false
    setDiff(null)
    setError("")
    api<Diff>(`/api/history/${scan.id}/diff?against=${oldId}`).then(
      (d) => !dead && setDiff(d),
      (e: Error) =>
        !dead &&
        setError(
          e instanceof ApiError && e.status === 404
            ? "One of the scans is no longer in the history."
            : e.message || "The local API did not answer.",
        ),
    )
    return () => {
      dead = true
    }
  }, [scan.id, oldId, reloads])

  const allItems = useMemo(() => (diff && oldId !== null ? buildDiffItems(diff, scan.id, oldId) : []), [diff, scan.id, oldId])
  const counts = useMemo(() => diffCounts(allItems), [allItems])
  const visibleItems = useMemo(() => filterDiffItems(allItems, kindFilter, severities, query), [allItems, kindFilter, severities, query])

  // Severity counts within the active delta tab (so filter pills reflect what's in the current view)
  const sevCounts = useMemo(() => {
    const scoped = kindFilter === "all" ? allItems : allItems.filter((i) => i.kind === kindFilter)
    const c: Record<Severity, number> = { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 }
    for (const item of scoped) {
      if (item.finding.severity in c) c[item.finding.severity]++
    }
    return c
  }, [allItems, kindFilter])

  const activeItem = useMemo(() => {
    if (selectedKey) {
      const exact = visibleItems.find((i) => itemKey(i) === selectedKey)
      if (exact) return exact
    }
    return visibleItems[0] ?? null
  }, [selectedKey, visibleItems])

  // Global j/k and ArrowDown/ArrowUp stepping inside Compare
  useEffect(() => {
    if (!visibleItems.length) return
    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return
      if (document.querySelector('[role="dialog"]')) return
      const tag = (e.target as HTMLElement | null)?.tagName
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return
      if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "j" && e.key !== "k") return
      e.preventDefault()
      const idx = activeItem ? visibleItems.findIndex((i) => itemKey(i) === itemKey(activeItem)) : -1
      const down = e.key === "ArrowDown" || e.key === "j"
      const nextIdx = down ? Math.min(visibleItems.length - 1, idx + 1) : Math.max(0, idx - 1)
      const next = visibleItems[nextIdx]
      if (next) {
        const k = itemKey(next)
        setSelectedKey(k)
        const el = listRef.current?.querySelector<HTMLElement>(`[data-diff-key="${CSS.escape(k)}"]`)
        el?.scrollIntoView({ block: "nearest" })
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [visibleItems, activeItem])

  if (oldId === null || !older) {
    return (
      <div className="mx-auto w-full max-w-[1680px] p-6">
        <Empty title="No earlier baseline scan to compare against">
          <p>
            Compare checks what was introduced or fixed since an earlier finished scan of the exact same target and source.
          </p>
          <div className="mt-4 flex flex-wrap justify-center gap-2">
            <Button variant="secondary" size="sm" onClick={onSwitchToFindings}>
              Back to findings
            </Button>
            <Button asChild size="sm">
              <Link to="/new">Run another scan</Link>
            </Button>
          </div>
        </Empty>
      </div>
    )
  }

  const lost = coverageLost(older.tools, scan.tools)
  const trusted = fixedTrusted(scan, lost)
  const verdict = diff ? compareVerdict(diff, scan, lost) : null

  const toggleSeverity = (s: Severity) =>
    setSeverities((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]))

  const openItem = (item: DiffItem) => {
    setSelectedKey(itemKey(item))
    if (typeof window !== "undefined" && !window.matchMedia("(min-width: 1280px)").matches) {
      setDrawerOpen(true)
    }
  }

  const deltaTabs: { id: "all" | DiffKind; label: string; count: number; accent: string }[] = [
    { id: "all", label: "All", count: counts.all, accent: "text-paper" },
    { id: "new", label: "+ New", count: counts.new, accent: counts.new ? "text-danger-ink" : "text-mute" },
    { id: "changed", label: "Changed", count: counts.changed, accent: counts.changed ? "text-caution-ink" : "text-mute" },
    { id: "fixed", label: trusted ? "− Fixed" : "− Gone", count: counts.fixed, accent: counts.fixed ? (trusted ? "text-safe-ink" : "text-caution-ink") : "text-mute" },
    { id: "unchanged", label: "Same", count: counts.unchanged, accent: "text-mute" },
  ]

  const hasFilters = kindFilter !== "all" || severities.length > 0 || query.trim().length > 0

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {/* Baseline Picker & Verdict Strip */}
      <div className="shrink-0 border-b border-line bg-ground px-4 py-3 sm:px-6">
        <div className="mx-auto grid w-full max-w-[1680px] gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2 text-label">
              <GitCompareArrows className="size-4 text-primary-ink" aria-hidden="true" />
              <label htmlFor="compare-baseline" className="caps text-mute">
                Baseline
              </label>
              {options.length > 1 ? (
                <select
                  id="compare-baseline"
                  value={oldId}
                  onChange={(e) => onChangeAgainst(Number(e.target.value))}
                  className="h-8 min-w-0 max-w-full rounded-md border border-line-strong bg-surface px-2.5 font-mono text-label text-paper transition-colors hover:border-field focus:border-primary"
                >
                  {options.map((o) => (
                    <option key={o.id} value={o.id}>
                      #{o.id} · {o.profile} · {when(o.started)} · {o.total} findings
                    </option>
                  ))}
                </select>
              ) : (
                <span className="well px-2.5 py-1 font-mono text-paper">
                  #{older.id} · <span className="capitalize">{older.profile}</span> · {when(older.started)}
                </span>
              )}
              <ArrowRight className="size-3.5 text-mute" aria-hidden="true" />
              <span className="well px-2.5 py-1 font-mono text-paper">
                Current <strong className="text-primary-ink">#{scan.id}</strong> · <span className="capitalize">{scan.profile}</span>
              </span>
            </div>

            {lost.length > 0 && (
              <span className="inline-flex items-center gap-1.5 rounded-md border border-caution/35 bg-caution/12 px-2.5 py-1 text-label font-semibold text-caution-ink">
                <AlertTriangle className="size-3.5 shrink-0" aria-hidden="true" />
                Coverage lost: {lost.join(", ")}
              </span>
            )}
          </div>

          {verdict && (
            <SignalBand level={verdict.level} word={verdict.word} className="py-2">
              {verdict.text}
            </SignalBand>
          )}
          {error && (
            <p role="alert" className="text-label font-semibold text-danger-ink">
              {error}
            </p>
          )}
        </div>
      </div>

      {/* Main Split-Pane Diff Workbench */}
      <div className="mx-auto flex min-h-0 w-full max-w-[1680px] flex-1 flex-col">
        {!diff && !error ? (
          <div className="p-6">
            <Empty title="Comparing scans" kind="busy">
              Computing new, changed, and fixed findings against #{oldId}…
            </Empty>
          </div>
        ) : diff && allItems.length === 0 ? (
          <div className="p-6">
            <Empty title="Neither scan has findings">Nothing to compare between #{oldId} and #{scan.id}.</Empty>
          </div>
        ) : diff ? (
          <div className="grid min-h-0 flex-1 xl:grid-cols-[minmax(0,1.06fr)_minmax(27rem,0.94fr)]">
            {/* Left Pane: Delta Filter Tabs + Search/Severity Bar + Scrollable Diff Spine */}
            <div className="flex min-h-0 min-w-0 flex-col border-line xl:border-r">
              <div className="shrink-0 grid gap-2.5 border-b border-line bg-panel px-4 py-2.5">
                {/* Interactive 5-Tab Delta Filter Strip */}
                <div role="tablist" aria-label="Filter by change status" className="flex flex-wrap items-center gap-1.5">
                  {deltaTabs.map((tab) => {
                    const active = kindFilter === tab.id
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setKindFilter(tab.id)}
                        className={cn(
                          "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-label font-semibold transition-colors",
                          active
                            ? "border-primary bg-select text-paper"
                            : "border-line-strong bg-surface/60 text-mute hover:border-field hover:text-paper",
                        )}
                      >
                        <span>{tab.label}</span>
                        <span className={cn("font-mono text-[11.5px] font-extrabold tabular-nums", active ? "text-primary-ink" : tab.accent)}>
                          {tab.count}
                        </span>
                      </button>
                    )
                  })}
                </div>

                {/* Search + Severity Pills */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative min-w-[12rem] flex-1">
                    <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-mute" aria-hidden="true" />
                    <Input
                      id="compare-q"
                      type="search"
                      aria-label="Filter diff findings"
                      value={query}
                      onChange={(e) => setQuery(e.target.value)}
                      placeholder="Filter by title, CWE, file, tool…"
                      className="pl-8"
                    />
                  </div>
                  <div role="group" aria-label="Filter diff by severity" className="flex flex-wrap items-center gap-1">
                    {SEVERITIES.map((s) => {
                      const on = severities.includes(s)
                      return (
                        <button
                          key={s}
                          type="button"
                          aria-pressed={on}
                          onClick={() => toggleSeverity(s)}
                          className={cn(
                            "inline-flex cursor-pointer items-baseline gap-1 rounded-md border px-2 py-1 text-[11px] font-bold uppercase tracking-[0.05em] transition-colors tabular-nums",
                            on
                              ? "border-primary bg-select text-paper"
                              : "border-line bg-surface/50 text-mute hover:border-line-strong hover:text-paper",
                          )}
                        >
                          <span className={sevCounts[s] ? SEV_INK[s] : "text-mute"}>{sevCounts[s]}</span>
                          <span>{SEV_SHORT[s]}</span>
                        </button>
                      )
                    })}
                  </div>
                </div>

                {/* Status line */}
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-label text-mute tabular-nums" aria-live="polite">
                  <span>
                    Showing <strong className="text-paper">{visibleItems.length}</strong> of {allItems.length}
                  </span>
                  {hasFilters && (
                    <button
                      type="button"
                      onClick={() => {
                        setKindFilter("all")
                        setSeverities([])
                        setQuery("")
                      }}
                      className="cursor-pointer font-semibold text-paper underline"
                    >
                      Clear filters
                    </button>
                  )}
                  <span className="ml-auto hidden text-[11px] text-mute xl:inline">↑ / ↓ or J / K to step</span>
                </div>
              </div>

              <div ref={listRef} className="min-h-0 flex-1 xl:overflow-y-auto">
                {visibleItems.length === 0 ? (
                  <div className="p-5">
                    <Empty title="No findings in this diff view">
                      {hasFilters
                        ? "Try switching delta tabs or clearing your search and severity filters."
                        : "Nothing changed in this category."}
                    </Empty>
                  </div>
                ) : (
                  <ul>
                    {visibleItems.map((item) => (
                      <li key={itemKey(item)}>
                        <DiffRow
                          item={item}
                          trusted={trusted}
                          selected={activeItem ? itemKey(activeItem) === itemKey(item) : false}
                          onOpen={() => openItem(item)}
                        />
                      </li>
                    ))}
                  </ul>
                )}

                {!!diff.suppressed && (
                  <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-well/40 px-4 py-3 text-label text-mute">
                    <span>
                      {diff.suppressed} suppressed {diff.suppressed === 1 ? "finding is" : "findings are"} omitted from Compare.
                    </span>
                    <button type="button" onClick={onSwitchToFindings} className="cursor-pointer font-semibold text-primary-ink hover:underline">
                      Review in Findings →
                    </button>
                  </div>
                )}
              </div>
            </div>

            {/* Right Pane (xl+): Docked Finding Inspector with Diff Banner */}
            <aside aria-label="Compare finding inspector" className="hidden min-h-0 bg-panel xl:flex xl:flex-col xl:overflow-y-auto">
              {activeItem ? (
                <FindingDetail
                  finding={activeItem.finding}
                  scanId={activeItem.scanId}
                  banner={<DiffBanner item={activeItem} newId={scan.id} oldId={oldId} trusted={trusted} />}
                  onChanged={onMutated}
                />
              ) : (
                <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-16 text-center text-mute">
                  <ShieldCheck className="size-8 text-safe-ink" aria-hidden="true" />
                  <p className="font-semibold text-paper">Select a diff item to inspect</p>
                  <p className="max-w-[32ch] text-label">
                    Inspect new, fixed, severity-changed, or unchanged findings with remediation steps and AI fix prompts.
                  </p>
                </div>
              )}
            </aside>
          </div>
        ) : null}
      </div>

      {/* Narrow-viewport Slide-over Drawer */}
      <FindingDrawer
        finding={drawerOpen && activeItem ? activeItem.finding : null}
        scanId={activeItem ? activeItem.scanId : scan.id}
        banner={activeItem ? <DiffBanner item={activeItem} newId={scan.id} oldId={oldId} trusted={trusted} /> : undefined}
        onChanged={onMutated}
        onClose={closeDrawer}
      />
    </div>
  )
}
