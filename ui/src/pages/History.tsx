import { ArrowLeft, ArrowRight, FileUp, GitCompareArrows, ShieldCheck, Trash2 } from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from "react"
import { Link, useSearchParams } from "react-router-dom"
import { FindingDetail, FindingDrawer } from "@/components/FindingDrawer"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { api, ApiError } from "@/lib/api"
import { comparable, compareVerdict, coverageLost, fixedTrusted, labelOf, type Diff, type ScanRow } from "@/lib/history"
import { duration, SEVERITIES } from "@/lib/live"
import type { FindingFull } from "@/lib/results"
import { sortFindings } from "@/lib/results"
import { SEV_BAR, SEV_INK } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty, Page, useScreenHeading } from "@/pages/Placeholder"
import { Row, SevTag } from "@/pages/Results"

const LEAD = "Earlier scans, SARIF imports, and side-by-side regression diffs."
const when = (s: number) => new Date(s * 1000).toLocaleString().replace(/ (AM|PM)$/, "\u00a0$1")
const id = (raw: string | null) => (raw && /^\d{1,9}$/.test(raw) ? Number(raw) : null)

function useRows(): { rows: ScanRow[] | null; error: string; reload: () => void } {
  const [rows, setRows] = useState<ScanRow[] | null>(null)
  const [error, setError] = useState("")
  const [n, setN] = useState(0)
  useEffect(() => {
    let dead = false
    setError("")
    api<ScanRow[]>("/api/history?limit=200").then(
      (r) => !dead && setRows(r),
      (e: Error) => !dead && setError(e.message || "The local API did not answer."),
    )
    return () => {
      dead = true
    }
  }, [n])
  return { rows, error, reload: () => setN((x) => x + 1) }
}

const MAX_IMPORT = 5 * 1024 * 1024

function ImportSarif({ onDone }: { onDone: () => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  async function pick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    e.target.value = ""
    if (!file) return
    setBusy(true)
    setMsg(null)
    try {
      if (file.size > MAX_IMPORT) throw new Error("That file is larger than 5 MB, the most that can be imported.")
      const r = await api<{ id: number; total: number }>(`/api/history/import?name=${encodeURIComponent(file.name)}`, {
        method: "POST",
        body: await file.text(),
        headers: { "Content-Type": "application/sarif+json" },
      })
      setMsg({ ok: true, text: `Imported ${file.name}: ${r.total} ${r.total === 1 ? "finding" : "findings"}, scan #${r.id}.` })
      onDone()
    } catch (err) {
      setMsg({ ok: false, text: (err as Error).message || "The local API did not answer." })
    } finally {
      setBusy(false)
    }
  }
  return (
    <div className="flex flex-col items-end gap-1">
      <input ref={input} type="file" accept=".sarif,.json,application/json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={pick} />
      <Button variant="secondary" size="sm" onClick={() => input.current?.click()} disabled={busy}>
        <FileUp aria-hidden="true" />
        {busy ? "Importing…" : "Import SARIF"}
      </Button>
      {msg && (
        <p role={msg.ok ? "status" : "alert"} className={cn("text-label font-medium", msg.ok ? "text-safe-ink" : "text-danger-ink")}>
          {msg.ok ? msg.text : `Not imported: ${msg.text}`}
        </p>
      )}
    </div>
  )
}

const SEV_SHORT: Record<string, string> = {
  Critical: "Crit",
  High: "High",
  Medium: "Med",
  Low: "Low",
  Info: "Info",
}

function MiniSeverity({ counts }: { counts: Record<string, number> }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  return (
    <div className="grid gap-1.5">
      <div className="flex flex-nowrap items-center gap-x-2.5 whitespace-nowrap text-[11.5px] tabular-nums">
        {total === 0 ? (
          <span className="font-semibold text-safe-ink">Clean</span>
        ) : (
          SEVERITIES.filter((s) => counts[s]).map((s) => (
            <span key={s} className={cn("font-semibold", SEV_INK[s])}>
              {counts[s]} <span className="font-medium opacity-85">{SEV_SHORT[s]}</span>
            </span>
          ))
        )}
      </div>
      {total > 0 && (
        <div className="flex h-1.5 w-full min-w-[10rem] max-w-[15rem] gap-0.5 overflow-hidden rounded-full bg-surface" aria-hidden="true">
          {SEVERITIES.filter((s) => counts[s]).map((s) => (
            <div key={s} className={SEV_BAR[s]} style={{ width: `${((counts[s] ?? 0) / total) * 100}%` }} />
          ))}
        </div>
      )}
    </div>
  )
}

function ScanTableRow({ s, canCompare, onDeleted }: { s: ScanRow; canCompare: boolean; onDeleted: () => void }) {
  const [asking, setAsking] = useState(false)
  const [problem, setProblem] = useState("")
  async function del() {
    try {
      await api(`/api/history/${s.id}`, { method: "DELETE" })
      onDeleted()
    } catch (e) {
      setProblem((e as Error).message || "The local API did not answer.")
      setAsking(false)
    }
  }
  const tone = s.status === "complete" ? "safe" : s.status === "failed" ? "warn" : "caution"
  return (
    <tr className="transition-colors hover:bg-surface/55">
      <td className="w-16 font-mono text-label font-bold text-primary-ink tabular-nums">#{s.id}</td>
      <td className="max-w-0">
        <div className="flex items-center gap-2">
          <Link to={s.status === "running" ? "/scan" : `/results?scan=${s.id}`} className="truncate font-semibold text-paper hover:text-primary-ink hover:underline" title={labelOf(s)}>
            {labelOf(s)}
          </Link>
          <Tag tone={tone} className="shrink-0">
            {s.status}
          </Tag>
        </div>
        <div className="mt-0.5 text-[11.5px] text-mute">
          <Dotted
            items={[
              <span key="w" className="whitespace-nowrap">{when(s.started)}</span>,
              s.profile === "imported" ? "SARIF import" : <span key="p" className="capitalize">{s.profile}</span>,
              s.finished && duration(s.finished - s.started),
            ]}
          />
        </div>
        {problem && (
          <p role="alert" className="mt-1 text-label font-medium text-danger-ink">
            Not deleted: {problem}
          </p>
        )}
      </td>
      <td className="hidden whitespace-nowrap md:table-cell">
        {s.status === "running" ? (
          <Link to="/scan" className="text-label font-semibold text-primary-ink underline">
            Live progress →
          </Link>
        ) : (
          <MiniSeverity counts={s.counts} />
        )}
      </td>
      <td className="whitespace-nowrap text-right">
        <div className="inline-flex flex-nowrap items-center justify-end gap-1.5">
          <Button asChild variant="secondary" size="sm">
            <Link to={`/results?scan=${s.id}`}>Results</Link>
          </Button>
          {s.status !== "running" && canCompare && (
            <Button asChild variant="secondary" size="sm">
              <Link to={`/history?compare=${s.id}`}>
                <GitCompareArrows aria-hidden="true" />
                Compare
              </Link>
            </Button>
          )}
          {asking ? (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-danger/35 bg-danger/10 px-2 py-0.5 text-label">
              <Button variant="danger" size="sm" onClick={del}>
                Delete
              </Button>
              <Button variant="ghost" size="sm" onClick={() => setAsking(false)}>
                Keep
              </Button>
            </span>
          ) : (
            <Button variant="ghost" size="icon" className="size-8" onClick={() => setAsking(true)} disabled={s.status === "running"} aria-label={`Delete scan #${s.id}`}>
              <Trash2 aria-hidden="true" />
            </Button>
          )}
        </div>
      </td>
    </tr>
  )
}

function DiffSection({
  title,
  tone,
  items,
  selectedId,
  onOpen,
  open,
}: {
  title: string
  tone?: "danger" | "safe" | "plain"
  items: FindingFull[]
  selectedId?: string | null
  onOpen: (f: FindingFull) => void
  open?: boolean
}) {
  if (!items.length) return null
  const sorted = sortFindings(items)
  const list = (
    <ul>
      {sorted.map((f) => (
        <li key={f.id}>
          <Row f={f} selected={selectedId === f.id} onOpen={() => onOpen(f)} />
        </li>
      ))}
    </ul>
  )
  const head = (
    <>
      <span className={cn("caps", tone === "danger" ? "text-danger-ink" : tone === "safe" ? "text-safe-ink" : "text-paper")}>{title}</span>
      <span className="font-mono text-[11px] font-bold text-mute tabular-nums">{items.length}</span>
    </>
  )
  return open ? (
    <section aria-label={title}>
      <div className="sticky top-0 z-[5] flex items-center justify-between border-b border-line bg-ground/95 px-4 py-1.5 backdrop-blur-xs">{head}</div>
      {list}
    </section>
  ) : (
    <details>
      <summary className="flex cursor-pointer items-center justify-between border-b border-line bg-ground/95 px-4 py-2">{head}</summary>
      {list}
    </details>
  )
}

function Compare({ rows, newId, againstParam }: { rows: ScanRow[]; newId: number; againstParam: number | null }) {
  const h1 = useScreenHeading("Compare scans")
  const [, setParams] = useSearchParams()
  const newer = rows.find((r) => r.id === newId)
  const options = useMemo(() => comparable(rows, newId), [rows, newId])
  const oldId = againstParam !== null && options.some((o) => o.id === againstParam) ? againstParam : options[0]?.id
  const older = rows.find((r) => r.id === oldId)
  const [diff, setDiff] = useState<Diff | null>(null)
  const [error, setError] = useState("")
  const [selectedF, setSelectedF] = useState<FindingFull | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const closeDrawer = useCallback(() => setDrawerOpen(false), [])
  const [reloads, setReloads] = useState(0)

  const changed = useCallback(() => {
    setSelectedF(null)
    setDrawerOpen(false)
    setReloads((n) => n + 1)
  }, [])

  useEffect(() => {
    if (oldId === undefined) return
    let dead = false
    setDiff(null)
    setSelectedF(null)
    setDrawerOpen(false)
    setError("")
    api<Diff>(`/api/history/${newId}/diff?against=${oldId}`).then(
      (d) => !dead && setDiff(d),
      (e: Error) => !dead && setError(e instanceof ApiError && e.status === 404 ? "One of the scans is no longer in the history." : e.message || "The local API did not answer."),
    )
    return () => {
      dead = true
    }
  }, [newId, oldId, reloads])

  const back = (
    <Button asChild variant="secondary" size="sm">
      <Link to="/history">
        <ArrowLeft aria-hidden="true" />
        All scans
      </Link>
    </Button>
  )

  if (!newer || oldId === undefined || !older)
    return (
      <Page title="Compare scans" lead={LEAD} actions={back}>
        <Empty title={newer ? "Nothing earlier to compare with" : "That scan is not in the history"}>
          {newer ? "Compare needs an earlier finished scan of the same target and source." : "It may have been deleted."}
        </Empty>
      </Page>
    )

  const lost = coverageLost(older.tools, newer.tools)
  const verdict = diff ? compareVerdict(diff, newer, lost) : null
  const moved = new Set(diff?.severity_changed.map((c) => c.id))
  const unchanged = diff ? diff.unchanged.filter((f) => !moved.has(f.id)) : []

  // Default desktop inspector selection: first New, else first Fixed, else first Unchanged
  const activeF =
    selectedF ??
    (diff ? sortFindings(diff.new_findings)[0] ?? sortFindings(diff.fixed)[0] ?? sortFindings(unchanged)[0] ?? null : null)

  const openFinding = (f: FindingFull) => {
    setSelectedF(f)
    if (typeof window !== "undefined" && !window.matchMedia("(min-width: 1280px)").matches) {
      setDrawerOpen(true)
    }
  }

  const activeScanId = activeF && diff?.fixed.some((f) => f.id === activeF.id) ? oldId : newId

  return (
    <div className="flex min-h-full flex-col xl:h-full xl:overflow-hidden">
      {/* Pinned Compare Header + Delta Strip */}
      <header className="shrink-0 border-b border-line bg-panel px-4 py-3.5 sm:px-6">
        <div className="mx-auto grid w-full max-w-[1680px] gap-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-3">
                <h1 ref={h1} tabIndex={-1} className="text-[18px] font-bold tracking-[-0.02em] text-paper focus:outline-none">
                  Compare scans
                </h1>
                <span className="truncate font-mono text-label text-mute">{labelOf(newer)}</span>
              </div>
              <div className="mt-1.5 flex flex-wrap items-center gap-2 text-label">
                <span className="well px-2.5 py-0.5 font-mono text-paper">
                  Newer <strong className="text-primary-ink">#{newer.id}</strong> · {when(newer.started)}
                </span>
                <span className="text-mute">vs</span>
                {options.length > 1 ? (
                  <select
                    id="against"
                    aria-label="Compare against scan"
                    value={oldId}
                    onChange={(e) => setParams({ compare: String(newId), against: e.target.value })}
                    className="h-7 min-w-0 rounded-md border border-line-strong bg-well px-2.5 font-mono text-label text-paper hover:border-field"
                  >
                    {options.map((o) => (
                      <option key={o.id} value={o.id}>
                        #{o.id} · {when(o.started)} · {o.total} findings
                      </option>
                    ))}
                  </select>
                ) : (
                  <span className="well px-2.5 py-0.5 font-mono text-paper">
                    Older <strong>#{older.id}</strong> · {when(older.started)}
                  </span>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              {diff && (
                <div className="flex items-center gap-4 text-label tabular-nums">
                  <div className="flex items-baseline gap-1">
                    <span className={cn("text-[18px] font-extrabold leading-none", diff.new_findings.length ? "text-danger-ink" : "text-mute")}>
                      +{diff.new_findings.length}
                    </span>
                    <span className="caps">New</span>
                  </div>
                  <div className="flex items-baseline gap-1">
                    <span className={cn("text-[18px] font-extrabold leading-none", diff.fixed.length ? "text-safe-ink" : "text-mute")}>
                      -{diff.fixed.length}
                    </span>
                    <span className="caps">{fixedTrusted(newer, lost) ? "Fixed" : "Gone"}</span>
                  </div>
                  <div className="flex items-baseline gap-1">
                    <span className={cn("text-[18px] font-extrabold leading-none", diff.severity_changed.length ? "text-caution-ink" : "text-mute")}>
                      {diff.severity_changed.length}
                    </span>
                    <span className="caps">Changed</span>
                  </div>
                  <div className="flex items-baseline gap-1">
                    <span className="text-[18px] font-extrabold leading-none text-mute">{unchanged.length}</span>
                    <span className="caps">Same</span>
                  </div>
                </div>
              )}
              {back}
            </div>
          </div>

          {verdict && <SignalBand level={verdict.level} word={verdict.word} className="py-2">{verdict.text}</SignalBand>}
          {error && (
            <p role="alert" className="text-label font-semibold text-danger-ink">
              {error}
            </p>
          )}
        </div>
      </header>

      {/* Split-Pane Diff Workbench */}
      <div className="mx-auto flex min-h-0 w-full max-w-[1680px] flex-1 flex-col">
        {!diff && !error ? (
          <div className="p-6">
            <Empty title="Comparing scans" kind="busy">Computing new, fixed, and escalated findings…</Empty>
          </div>
        ) : diff && !diff.new_findings.length && !diff.fixed.length && !diff.unchanged.length ? (
          <div className="p-6">
            <Empty title="Neither scan has findings">Nothing to compare.</Empty>
          </div>
        ) : diff ? (
          <div className="grid min-h-0 flex-1 xl:grid-cols-[minmax(0,1.06fr)_minmax(27rem,0.94fr)]">
            <div className="min-h-0 border-line xl:overflow-y-auto xl:border-r">
              <DiffSection title="New findings" tone="danger" items={diff.new_findings} selectedId={activeF?.id} onOpen={openFinding} open />
              {diff.severity_changed.length > 0 && (
                <section aria-label="Severity changed">
                  <div className="sticky top-0 z-[5] flex items-center justify-between border-b border-line bg-ground/95 px-4 py-1.5 backdrop-blur-xs">
                    <span className="caps text-caution-ink">Severity changed</span>
                    <span className="font-mono text-[11px] font-bold text-mute tabular-nums">{diff.severity_changed.length}</span>
                  </div>
                  <ul className="divide-y divide-line">
                    {diff.severity_changed.map((c) => (
                      <li key={c.id} className="flex flex-wrap items-center gap-2.5 px-4 py-3">
                        <SevTag s={c.from} />
                        <ArrowRight className="size-4 text-mute" aria-hidden="true" />
                        <span className="sr-only">to</span>
                        <SevTag s={c.to} />
                        <span className="min-w-0 break-words font-semibold text-paper">{c.title}</span>
                      </li>
                    ))}
                  </ul>
                </section>
              )}
              <DiffSection title={fixedTrusted(newer, lost) ? "Fixed" : "Gone"} tone="safe" items={diff.fixed} selectedId={activeF?.id} onOpen={openFinding} open />
              <DiffSection title="Unchanged" items={unchanged} selectedId={activeF?.id} onOpen={openFinding} />
              {!!diff.suppressed && (
                <p className="border-t border-line px-4 py-3 text-label text-mute">
                  {diff.suppressed} suppressed {diff.suppressed === 1 ? "finding is" : "findings are"} omitted. Manage suppressions from the scan's Results view.
                </p>
              )}
            </div>

            <aside aria-label="Finding inspector" className="hidden min-h-0 bg-panel xl:flex xl:flex-col xl:overflow-y-auto">
              {activeF ? (
                <FindingDetail finding={activeF} scanId={activeScanId} onChanged={changed} />
              ) : (
                <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-16 text-center text-mute">
                  <ShieldCheck className="size-8 text-safe-ink" aria-hidden="true" />
                  <p className="font-semibold text-paper">Select a finding to inspect</p>
                </div>
              )}
            </aside>
          </div>
        ) : null}
      </div>

      <FindingDrawer finding={drawerOpen ? activeF : null} scanId={activeScanId} onChanged={changed} onClose={closeDrawer} />
    </div>
  )
}

export default function History() {
  const [params] = useSearchParams()
  const { rows, error, reload } = useRows()
  const compare = id(params.get("compare"))

  if (error)
    return (
      <Page title="History" lead={LEAD}>
        <Empty title="The history could not be loaded" kind="problem">
          {error}{" "}
          <button type="button" onClick={reload} className="font-semibold text-primary-ink underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (!rows)
    return (
      <Page title="History" lead={LEAD}>
        <Empty title="Loading history" kind="busy">Reading past scans…</Empty>
      </Page>
    )
  if (compare !== null) return <Compare rows={rows} newId={compare} againstParam={id(params.get("against"))} />

  return (
    <Page title="History" lead={LEAD} actions={<ImportSarif onDone={reload} />}>
      {rows.length === 0 ? (
        <Empty title="No scans yet">
          Finished scans appear here, newest first.{" "}
          <Link to="/new" className="font-semibold text-primary-ink underline">
            Start a scan
          </Link>
          .
        </Empty>
      ) : (
        <div className="sheet overflow-x-auto">
          <table className="ruled">
            <thead>
              <tr>
                <th className="w-16">Scan</th>
                <th>Target &amp; run</th>
                <th className="hidden whitespace-nowrap md:table-cell">Findings</th>
                <th className="whitespace-nowrap text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s) => (
                <ScanTableRow
                  key={s.id}
                  s={s}
                  canCompare={comparable(rows, s.id).length > 0}
                  onDeleted={() => {
                    reload()
                    document.querySelector<HTMLElement>("main h1")?.focus()
                  }}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  )
}
