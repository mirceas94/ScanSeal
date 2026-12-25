import { FileUp, GitCompareArrows, History as HistoryIcon, Search, ShieldOff, Trash2 } from "lucide-react"
import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react"
import { Link, useNavigate, useSearchParams } from "react-router-dom"
import { SuppressionsView } from "@/components/SuppressionsView"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { comparable, filterScanRows, filterScansByProject, labelOf, type ScanRow } from "@/lib/history"
import { duration, SEVERITIES } from "@/lib/live"
import type { Project } from "@/lib/scan"
import { SEV_BAR, SEV_INK } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty, Page } from "@/pages/Placeholder"

const LEAD = "Past scans, SARIF imports, regression comparisons, and suppression decisions."
const when = (s: number) => new Date(s * 1000).toLocaleString().replace(/ (AM|PM)$/, "\u00a0$1")

const LIMIT = 200     // the list loads at most this many: say so instead of implying that is every scan

function useProjects(): { projects: Project[]; loaded: boolean } {
  const [projects, setProjects] = useState<Project[]>([])
  const [loaded, setLoaded] = useState(false)
  useEffect(() => {
    let dead = false
    api<Project[]>("/api/projects").then(
      (rows) => {
        if (dead) return
        setProjects(Array.isArray(rows) ? rows : [])
        setLoaded(true)
      },
      () => {
        if (!dead) setLoaded(true)
      },
    )
    return () => {
      dead = true
    }
  }, [])
  return { projects, loaded }
}

function chipClass(on: boolean): string {
  return cn(
    "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1 text-label font-semibold transition-colors",
    on ? "border-primary bg-select text-paper" : "border-line-strong bg-surface/60 text-mute hover:border-field hover:text-paper",
  )
}

function useRows(): { rows: ScanRow[] | null; error: string; reload: () => void } {
  const [rows, setRows] = useState<ScanRow[] | null>(null)
  const [error, setError] = useState("")
  const [n, setN] = useState(0)
  useEffect(() => {
    let dead = false
    setError("")
    api<ScanRow[]>(`/api/history?limit=${LIMIT}`).then(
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

function ScanTableRow({ s, canCompare, projectName, onDeleted }: { s: ScanRow; canCompare: boolean; projectName?: string; onDeleted: () => void }) {
  const nav = useNavigate()
  const [asking, setAsking] = useState(false)
  const [problem, setProblem] = useState("")
  const [deleting, setDeleting] = useState(false)
  const dest = s.status === "running" ? "/scan" : `/scans/${s.id}`
  async function del() {
    if (deleting) return     // a double click sent a second DELETE, which failed with 404 on the row being removed
    setDeleting(true)
    try {
      await api(`/api/history/${s.id}`, { method: "DELETE" })
      onDeleted()
    } catch (e) {
      setProblem((e as Error).message || "The local API did not answer.")
      setAsking(false)
      setDeleting(false)
    }
  }
  const tone = s.status === "complete" ? "safe" : s.status === "failed" ? "warn" : "caution"
  return (
    <tr
      onClick={(e) => {
        if ((e.target as HTMLElement).closest("a, button")) return
        if (window.getSelection()?.toString()) return
        nav(dest)
      }}
      className="cursor-pointer transition-colors hover:bg-surface/55"
    >
      <td className="w-16 font-mono text-label font-bold text-primary-ink tabular-nums">#{s.id}</td>
      <td className="max-w-0">
        <div className="flex items-center gap-2">
          <Link to={dest} className="truncate font-semibold text-paper hover:text-primary-ink hover:underline" title={labelOf(s)}>
            {labelOf(s)}
          </Link>
          <Tag tone={tone} className="shrink-0">
            {s.status}
          </Tag>
          {projectName && (
            <span title={`Saved project: ${projectName}`} className="min-w-0 shrink-0">
              <Tag tone="accent" className="max-w-[14rem] normal-case tracking-normal">
                <span className="min-w-0 truncate">{projectName}</span>
              </Tag>
            </span>
          )}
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
          {s.status !== "running" && canCompare && (
            <Button asChild variant="secondary" size="sm">
              <Link to={`/scans/${s.id}?tab=compare`}>
                <GitCompareArrows aria-hidden="true" />
                Compare
              </Link>
            </Button>
          )}
          {asking ? (
            <span className="inline-flex items-center gap-1.5 rounded-md border border-danger/35 bg-danger/10 px-2 py-0.5 text-label">
              <Button variant="danger" size="sm" onClick={del} disabled={deleting}>
                {deleting ? "Deleting…" : "Delete"}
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

export default function History() {
  const [params, setParams] = useSearchParams()
  const tab: "scans" | "suppressions" = params.get("tab") === "suppressions" ? "suppressions" : "scans"
  const { rows, error, reload } = useRows()
  const { projects, loaded: projectsLoaded } = useProjects()
  const [query, setQuery] = useState("")
  const [projectFilter, setProjectFilter] = useState<number | null>(null)

  useEffect(() => {
    if (projectsLoaded && projectFilter !== null && !projects.some((p) => p.id === projectFilter)) {
      setProjectFilter(null)
    }
  }, [projectsLoaded, projects, projectFilter])

  const projectNames = useMemo(() => new Map(projects.map((p) => [p.id, p.name])), [projects])
  const filtered = useMemo(() => {
    if (!rows) return []
    return filterScanRows(filterScansByProject(rows, projectFilter), query)
  }, [rows, projectFilter, query])

  const setTab = (next: "scans" | "suppressions") => {
    const p = new URLSearchParams(params)
    if (next === "suppressions") p.set("tab", "suppressions")
    else p.delete("tab")
    setParams(p, { replace: true })
  }

  return (
    <Page title="Scans" lead={LEAD} actions={tab === "scans" ? <ImportSarif onDone={reload} /> : undefined}>
      <div className="grid gap-5">
        <div
          role="tablist"
          aria-label="Scans and suppressions views"
          className="inline-flex w-fit items-center rounded-md border border-line-strong bg-well p-0.5"
        >
          <button
            type="button"
            role="tab"
            aria-selected={tab === "scans"}
            onClick={() => setTab("scans")}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded px-3 py-1 text-label font-semibold transition-colors",
              tab === "scans" ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
            )}
          >
            <HistoryIcon className="size-3.5" aria-hidden="true" />
            Scans
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={tab === "suppressions"}
            onClick={() => setTab("suppressions")}
            className={cn(
              "inline-flex cursor-pointer items-center gap-1.5 rounded px-3 py-1 text-label font-semibold transition-colors",
              tab === "suppressions" ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
            )}
          >
            <ShieldOff className="size-3.5" aria-hidden="true" />
            Suppressions
          </button>
        </div>

        {tab === "suppressions" ? (
          <SuppressionsView />
        ) : error ? (
          <Empty title="Scans could not be loaded" kind="problem">
            {error}{" "}
            <button type="button" onClick={reload} className="font-semibold text-primary-ink underline">
              Try again
            </button>
          </Empty>
        ) : !rows ? (
          <Empty title="Loading scans" kind="busy">
            Reading saved scans…
          </Empty>
        ) : rows.length === 0 ? (
          <Empty title="No scans yet">
            Finished scans appear here, newest first.{" "}
            <Link to="/new" className="font-semibold text-primary-ink underline">
              Start a scan
            </Link>
            .
          </Empty>
        ) : (
          <div className="grid gap-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="relative min-w-[16rem] max-w-md flex-1">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-mute" aria-hidden="true" />
                <Input
                  type="search"
                  aria-label="Filter scans"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Filter by target, profile, status, or #id…"
                  className="pl-8"
                />
              </div>
              <p className="text-label text-mute tabular-nums" aria-live="polite">
                Showing <strong className="text-paper">{filtered.length}</strong> of {rows.length >= LIMIT ? `the newest ${LIMIT}` : rows.length}{" "}
                {rows.length === 1 ? "scan" : "scans"}
              </p>
            </div>

            {projects.length > 0 && (
              <div role="group" aria-label="Filter scans by project" className="flex flex-wrap items-center gap-1.5">
                <button type="button" aria-pressed={projectFilter === null} onClick={() => setProjectFilter(null)} className={chipClass(projectFilter === null)}>
                  All projects
                </button>
                {projects.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    aria-pressed={projectFilter === p.id}
                    onClick={() => setProjectFilter(p.id)}
                    title={p.target_url || p.source_path || p.name}
                    className={chipClass(projectFilter === p.id)}
                  >
                    {p.name}
                  </button>
                ))}
              </div>
            )}

            {filtered.length === 0 ? (
              <Empty title="No scans match that filter">
                Try another target, profile, or scan ID{projectFilter !== null ? ", or project" : ""}, or{" "}
                <button
                  type="button"
                  onClick={() => {
                    setQuery("")
                    setProjectFilter(null)
                  }}
                  className="cursor-pointer font-semibold text-primary-ink underline"
                >
                  clear the filter
                </button>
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
                    {filtered.map((s) => (
                      <ScanTableRow
                        key={s.id}
                        s={s}
                        canCompare={comparable(rows, s.id).length > 0}
                        projectName={
                          s.project_id !== null && s.project_id !== undefined
                            ? projectNames.get(s.project_id) ?? `Project #${s.project_id}`
                            : undefined
                        }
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
          </div>
        )}
      </div>
    </Page>
  )
}
