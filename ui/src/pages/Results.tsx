import { Download } from "lucide-react"
import { useCallback, useEffect, useMemo, useState } from "react"
import { Link, useSearchParams } from "react-router-dom"
import { FindingDrawer } from "@/components/FindingDrawer"
import { Dotted, Stamp, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { api, ApiError, apiFile, saveBlob } from "@/lib/api"
import { isRepo } from "@/lib/history"
import { duration, SEVERITIES, type Severity } from "@/lib/live"
import {
  applyFilters, brokenTools, countBySeverity, facet, fileNameFrom, filtersActive, groupFindings, NO_FILTERS, placeOf, sortFindings, SUPPRESS_WORD, TOOL_TAG, toolsOf,
  certificateOf, verdictOf, type Filters, type FindingFull, type GroupBy, type StoredScan, type ToolStatus,
} from "@/lib/results"
import type { ToolInfo } from "@/lib/scan"
import { loadTools } from "@/lib/tools"
import { SEV_FILL, SEV_INK } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty, Page } from "@/pages/Placeholder"

type Loaded =
  | { kind: "loading" }
  | { kind: "ready"; scan: StoredScan }
  | { kind: "none" } // no finished scan yet
  | { kind: "missing" } // unknown or invalid id
  | { kind: "error"; message: string }

/** `?scan=<id>`, or the latest finished scan when the link carries none (the rail link). */
function useStoredScan(param: string | null): { state: Loaded; retry: () => void; refresh: () => void } {
  const [state, setState] = useState<Loaded>({ kind: "loading" })
  const [n, setN] = useState(0)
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
  // re-read the open scan without the loading screen: filters and the open drawer stay (used after a suppression)
  const refresh = () => {
    if (state.kind === "ready") api<StoredScan>(`/api/history/${state.scan.id}`).then((scan) => setState({ kind: "ready", scan }), () => {})
  }
  return { state, retry: () => setN((x) => x + 1), refresh }
}

const SELECT = "h-9 min-w-0 rounded-md border border-field bg-well px-3 text-body text-paper hover:border-mute"

const GROUPS: { id: GroupBy; label: string }[] = [
  { id: "fix", label: "Fix first" },
  { id: "severity", label: "Severity" },
  { id: "tool", label: "Tool" },
  { id: "owasp", label: "OWASP category" },
]

const EXPORTS: { fmt: string; label: string; ext: string }[] = [
  { fmt: "html", label: "HTML report", ext: "html" },
  { fmt: "pdf", label: "PDF", ext: "pdf" },
  { fmt: "json", label: "JSON", ext: "json" },
  { fmt: "sarif", label: "SARIF", ext: "sarif" },
  { fmt: "sbom", label: "SBOM", ext: "cdx.json" },
]

/** One ruled field of the certificate head: small-caps label over the value. */
function Field({ label, mono, children }: { label: string; mono?: boolean; children: string }) {
  return (
    <div className="min-w-0 border-b border-line pb-1.5">
      <dt className="caps">{label}</dt>
      <dd className={cn("break-all font-semibold", mono && "font-mono text-label")}>{children}</dd>
    </div>
  )
}

function CountBar({ counts, active, onToggle }: { counts: Record<Severity, number>; active: Severity[]; onToggle: (s: Severity) => void }) {
  return (
    <ul className="sheet grid grid-cols-5 divide-x divide-line" aria-label="Filter by severity">
      {SEVERITIES.map((s) => {
        const on = active.includes(s)
        return (
          <li key={s}>
            <button
              type="button"
              aria-pressed={on}
              onClick={() => onToggle(s)}
              className={cn("grid w-full justify-items-start gap-0.5 px-3 py-2 text-left transition-colors hover:bg-select", on && "bg-select")}
            >
              <span className={cn("text-verdict font-extrabold leading-none tabular-nums", counts[s] ? SEV_INK[s] : "text-mute")}>{counts[s]}</span>
              <span className="flex items-center gap-1.5 text-label font-semibold">
                <span className={cn("size-2.5 shrink-0", counts[s] ? SEV_FILL[s].split(" ")[0] : "bg-line")} aria-hidden="true" />
                {s}
              </span>
            </button>
          </li>
        )
      })}
    </ul>
  )
}

export function SevTag({ s }: { s: Severity }) {
  return (
    <span className={cn("inline-block rounded-sm px-1.5 py-0.5 text-label font-black uppercase leading-none tracking-[0.06em]", SEV_FILL[s])}>{s}</span>
  )
}

/** Critical and High under "Fix first": the full label, with the fix advice. */
function LabelCard({ f, n, onOpen }: { f: FindingFull; n?: number; onOpen: () => void }) {
  return (
    <button type="button" onClick={onOpen} className="sheet grid w-full gap-1.5 px-4 py-3 text-left hover:bg-select">
      <span className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
        {n !== undefined && <span className="min-w-6 font-mono font-extrabold tabular-nums text-order">{n}</span>}
        <SevTag s={f.severity} />
        <span className="font-mono text-label text-mute">{f.id}</span>
        {f.known_exploited && <Tag tone="warn">Known exploited</Tag>}
        {f.suppressed && <Tag>{SUPPRESS_WORD[f.suppressed.status]}</Tag>}
        <span className="ml-auto text-label text-mute">{toolsOf(f).join(", ")}</span>
      </span>
      <span className="break-words font-bold">{f.title}</span>
      <span className="break-all text-label text-mute">{placeOf(f)}</span>
      {f.remediation && (
        <span className="line-clamp-2 break-words text-label">
          <span className="font-extrabold uppercase tracking-wider text-mute">Fix </span>
          {f.remediation}
        </span>
      )}
    </button>
  )
}

export function Row({ f, n, onOpen }: { f: FindingFull; n?: number; onOpen: () => void }) {
  return (
    <button
      type="button"
      onClick={onOpen}
      className={cn("grid w-full items-baseline gap-x-2 border-b border-line px-1 py-2 text-left hover:bg-select", n === undefined ? "grid-cols-[4.75rem_1fr]" : "grid-cols-[2rem_4.75rem_1fr]")}
    >
      {n !== undefined && <span className="font-mono font-extrabold tabular-nums text-order">{n}</span>}
      <span className="justify-self-start">
        <SevTag s={f.severity} />
      </span>
      <span className="min-w-0">
        <span className="block truncate font-semibold" title={f.title}>
          {f.title}
        </span>
        <span className="block truncate text-label text-mute" title={placeOf(f)}>
          <Dotted items={[f.known_exploited && "Known exploited", f.suppressed && SUPPRESS_WORD[f.suppressed.status], f.id, placeOf(f), toolsOf(f).join(", ")]} />
        </span>
      </span>
    </button>
  )
}

/** How each tool ended. Open when one did not run, so a missing tool never reads as a clean result. Install
 *  commands come from the tool check, loaded only when a tool is missing (it probes every tool). */
function ToolStatusList({ tools }: { tools: ToolStatus[] }) {
  const [hints, setHints] = useState<Record<string, ToolInfo["hint"]>>({})
  const anyMissing = tools.some((t) => t.status === "missing")
  useEffect(() => {
    if (!anyMissing) return
    let dead = false
    loadTools().then(
      (list) => !dead && setHints(Object.fromEntries(list.map((t) => [t.name, t.hint]))),
      () => {}, // no hint is fine: the row still says the tool is missing
    )
    return () => {
      dead = true
    }
  }, [anyMissing])

  if (!tools.length) return <p className="text-label text-mute">Tool status was not recorded for this scan.</p>
  const broken = brokenTools(tools)
  const sorted = [...tools].sort((a, b) => Number(broken.includes(b)) - Number(broken.includes(a)) || a.tool.localeCompare(b.tool))
  return (
    <details open={broken.length > 0} className="group rounded-lg border border-line">
      <summary className="cursor-pointer px-4 py-2.5 font-bold">
        Tools <span className="text-mute tabular-nums">{tools.length}</span>
        {broken.length > 0 && <span className="ml-2 text-label font-extrabold uppercase tracking-wider text-paper">{broken.length} did not run</span>}
      </summary>
      <ul className="grid border-t border-line">
        {sorted.map((t) => {
          const tag = TOOL_TAG[t.status] ?? { tone: "plain" as const, word: t.status }
          const hint = t.status === "missing" ? hints[t.tool] : undefined
          return (
            <li
              key={t.tool}
              className="grid grid-cols-[minmax(0,1fr)_auto] items-baseline gap-x-3 gap-y-0.5 border-b border-line px-4 py-2 last:border-b-0 sm:grid-cols-[minmax(6rem,10rem)_5.5rem_1fr]"
            >
              <span className="truncate font-semibold" title={t.tool}>
                {t.tool}
              </span>
              <span>
                <Tag tone={tag.tone}>{tag.word}</Tag>
              </span>
              <span className="col-span-2 min-w-0 text-label sm:col-span-1">
                {t.status === "ok" && <span className="tabular-nums">{t.findings} found</span>}
                {t.detail && <span className="block break-words text-mute">{t.detail}</span>}
                {hint && (hint.command || hint.url) && (
                  <span className="block">
                    Install: <code className="break-all">{hint.command || hint.url}</code>
                  </span>
                )}
              </span>
            </li>
          )
        })}
      </ul>
    </details>
  )
}

const PAGE = 100

function Exports({ scan }: { scan: StoredScan }) {
  const [busy, setBusy] = useState("")
  const [problem, setProblem] = useState<{ fmt: string; message: string } | null>(null)
  const items = EXPORTS.filter((e) => e.fmt !== "sbom" || (scan.source_path && !isRepo(scan.source_path))) // a repository's copy is deleted after its scan: no SBOM to build later

  async function run(e: (typeof EXPORTS)[number]) {
    setBusy(e.fmt)
    setProblem(null)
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
    <div role="group" aria-label="Export" className="grid gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="flex items-center gap-1.5 text-label font-extrabold uppercase tracking-wider text-mute">
          <Download className="size-4" aria-hidden="true" />
          Export
        </span>
        {items.map((e) => (
          <Button key={e.fmt} variant="secondary" size="sm" onClick={() => run(e)} disabled={!!busy || scan.status === "running"}>
            {busy === e.fmt ? "Preparing…" : e.label}
          </Button>
        ))}
      </div>
      {problem && (
        <p role="alert" className="text-label font-bold text-paper">
          {EXPORTS.find((e) => e.fmt === problem.fmt)?.label} was not created: {problem.message}
        </p>
      )}
    </div>
  )
}

export default function Results() {
  const [params] = useSearchParams()
  const { state, retry, refresh } = useStoredScan(params.get("scan"))
  const [filters, setFilters] = useState<Filters>(NO_FILTERS)
  const [by, setBy] = useState<GroupBy>("fix")
  const [limit, setLimit] = useState(PAGE)
  const [openId, setOpenId] = useState<string | null>(null)
  const scan = state.kind === "ready" ? state.scan : null

  useEffect(() => {
    setFilters(NO_FILTERS)
    setLimit(PAGE)
    setOpenId(null)
  }, [scan?.id])
  useEffect(() => setLimit(PAGE), [filters, by])

  const all = useMemo(() => scan?.findings ?? [], [scan])
  const counts = useMemo(() => countBySeverity(all), [all])
  const suppressedCount = useMemo(() => all.filter((f) => f.suppressed).length, [all])
  const exploitedCount = useMemo(() => all.filter((f) => f.known_exploited).length, [all])
  const shown = useMemo(() => applyFilters(all, filters), [all, filters])
  const groups = useMemo(() => groupFindings(shown, by), [shown, by])
  const openFindings = useMemo(() => all.filter((f) => !f.suppressed), [all])
  // stable fix numbers per scan: the open findings in fix order, whatever the filters or grouping show
  const fixNo = useMemo(() => new Map(sortFindings(openFindings).map((f, i) => [f.id, i + 1])), [openFindings])
  const tools = useMemo(() => facet(openFindings, "tool"), [openFindings])
  const owasp = useMemo(() => facet(openFindings, "owasp"), [openFindings])
  const open = all.find((f) => f.id === openId) ?? null
  const close = useCallback(() => setOpenId(null), [])

  const lead = "How bad it is, then what to fix first."
  if (state.kind === "loading")
    return (
      <Page title="Results" lead={lead}>
        <Empty title="Loading results" kind="busy">Reading the scan from the local history…</Empty>
      </Page>
    )
  if (state.kind === "error")
    return (
      <Page title="Results" lead={lead}>
        <Empty title="The results could not be loaded" kind="problem">
          {state.message}{" "}
          <button type="button" onClick={retry} className="font-semibold text-paper underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (state.kind === "missing")
    return (
      <Page title="Results" lead={lead}>
        <Empty title="That scan is not in the history">
          It may have been deleted. Pick another one in{" "}
          <Link to="/history" className="font-semibold text-paper underline">
            History
          </Link>
          .
        </Empty>
      </Page>
    )
  if (state.kind === "none" || !scan)
    return (
      <Page title="Results" lead={lead}>
        <Empty title="No results to show yet">
          Finish a scan, or open one from{" "}
          <Link to="/history" className="font-semibold text-paper underline">
            History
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

  return (
    <Page title="Results" lead={lead}>
      <div className="grid gap-5">
        <section aria-label="Certificate" className="sheet grid md:grid-cols-[1fr_auto]">
          <dl className="grid content-start gap-x-6 gap-y-3 p-4 sm:grid-cols-2">
            <Field label="Scan">{`#${scan.id}`}</Field>
            <Field label="Tested">{[new Date(scan.started * 1000).toLocaleString(), took].filter(Boolean).join(" · ")}</Field>
            {scan.target_url && <Field label="Web target" mono>{scan.target_url}</Field>}
            {scan.source_path && <Field label={isRepo(scan.source_path) ? "Repository" : "Source folder"} mono>{scan.source_path}</Field>}
            <Field label="Profile">{scan.profile}</Field>
            <Field label="Status">{scan.status}</Field>
          </dl>
          <div className="grid content-center justify-items-start gap-3 border-t border-line p-5 md:min-w-[17rem] md:border-l md:border-t-0">
            <span className="caps">Verdict</span>
            <Stamp tone={cert.tone}>{cert.stamp}</Stamp>
            <p className="max-w-[26ch] font-semibold">{cert.line}</p>
            {verdict.text && cert.stamp !== "IN PROGRESS" && <p className="max-w-[30ch] text-label text-mute">{verdict.text}</p>}
          </div>
        </section>

        <CountBar counts={counts} active={filters.severities} onToggle={toggleSeverity} />

        <section aria-label="Not tested" className="sheet p-4">
          <h2 className="caps">Not tested</h2>
          {cert.notTested.length === 0 ? (
            <p className="mt-1 text-label">Every tool ran.</p>
          ) : (
            <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-1">
              {cert.notTested.map((t) => (
                <li key={t.tool} className="flex items-center gap-2">
                  <span className="font-semibold">{t.tool}</span>
                  <Tag tone={(TOOL_TAG[t.status] ?? { tone: "plain" as const }).tone}>{(TOOL_TAG[t.status] ?? { word: t.status }).word}</Tag>
                </li>
              ))}
            </ul>
          )}
        </section>

        <Exports scan={scan} />
        <ToolStatusList tools={scan.tools ?? []} />

        {all.length > 0 && (
          <div className="flex flex-wrap items-end gap-3">
            <div className="grid min-w-[12rem] flex-1 gap-1">
              <label htmlFor="q" className="text-label font-semibold">
                Search
              </label>
              <Input id="q" type="search" value={filters.query} onChange={(e) => patch({ query: e.target.value })} placeholder="Title, ID, file, CWE…" />
            </div>
            <div className="grid gap-1">
              <label htmlFor="tool" className="text-label font-semibold">
                Tool
              </label>
              <select id="tool" className={SELECT} value={filters.tool} onChange={(e) => patch({ tool: e.target.value })}>
                <option value="">All tools</option>
                {tools.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.value} ({t.count})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid gap-1">
              <label htmlFor="owasp" className="text-label font-semibold">
                OWASP
              </label>
              <select id="owasp" className={cn(SELECT, "max-w-[16rem]")} value={filters.owasp} onChange={(e) => patch({ owasp: e.target.value })}>
                <option value="">All categories</option>
                {owasp.map((t) => (
                  <option key={t.value} value={t.value}>
                    {t.value} ({t.count})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid gap-1">
              <label htmlFor="by" className="text-label font-semibold">
                Group by
              </label>
              <select id="by" className={SELECT} value={by} onChange={(e) => setBy(e.target.value as GroupBy)}>
                {GROUPS.map((g) => (
                  <option key={g.id} value={g.id}>
                    {g.label}
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}

        {all.length > 0 && (
          <p className="text-label text-mute tabular-nums" aria-live="polite">
            Showing {shown.length} of {filters.showSuppressed ? all.length : openFindings.length}
            {suppressedCount > 0 && (
              <>
                <span aria-hidden="true" className="mx-2">
                  ·
                </span>
                <button type="button" aria-pressed={filters.showSuppressed} onClick={() => patch({ showSuppressed: !filters.showSuppressed })} className="font-semibold text-paper underline">
                  {filters.showSuppressed ? "Hide" : "Show"} {suppressedCount} suppressed
                </button>
              </>
            )}
            {exploitedCount > 0 && (
              <>
                <span aria-hidden="true" className="mx-2">
                  ·
                </span>
                <button type="button" aria-pressed={filters.exploited} onClick={() => patch({ exploited: !filters.exploited })} className="font-semibold text-paper underline">
                  {filters.exploited ? "Show all" : `Only ${exploitedCount} known exploited`}
                </button>
              </>
            )}
            {active && (
              <>
                <span aria-hidden="true" className="mx-2">
                  ·
                </span>
                <button type="button" onClick={() => setFilters(NO_FILTERS)} className="font-semibold text-paper underline">
                  Clear filters
                </button>
              </>
            )}
          </p>
        )}

        {all.length === 0 ? (
          <Empty title={scan.status === "failed" ? "Nothing was kept" : scan.status === "running" ? "Findings are stored when the scan ends" : "No findings in this scan"}>
            {scan.status === "running" ? (
              <>
                Watch them arrive on the{" "}
                <Link to="/scan" className="font-semibold text-paper underline">
                  Scan screen
                </Link>
                .
              </>
            ) : scan.status === "failed"
              ? "A failed scan does not store findings."
              : brokenTools(scan.tools).length
                ? "Nothing was reported by the tools that ran. Some tools did not run; see Tools above."
                : "Nothing was reported by the tools that ran."}
          </Empty>
        ) : shown.length === 0 ? (
          openFindings.length === 0 && !filters.showSuppressed ? (
            <Empty title="Every finding is suppressed">Suppressed is not fixed. Use “Show {suppressedCount} suppressed” above to review or undo them.</Empty>
          ) : (
            <Empty title="No finding matches these filters">Widen the search or clear the filters.</Empty>
          )
        ) : (
          groups.map((g) => {
            const items = g.items.slice(0, Math.max(0, budget))
            budget -= items.length
            if (!items.length) return null
            const full = by === "fix" && g.key === "fix"
            return (
              <section key={g.key} aria-label={g.title} className="grid gap-2">
                <h2 className="text-title font-bold">
                  {g.title} <span className="text-mute tabular-nums">{g.items.length}</span>
                </h2>
                <ul className="grid gap-2">
                  {items.map((f) => (
                    <li key={f.id}>{full ? <LabelCard f={f} n={fixNo.get(f.id)} onOpen={() => setOpenId(f.id)} /> : <Row f={f} n={fixNo.get(f.id)} onOpen={() => setOpenId(f.id)} />}</li>
                  ))}
                </ul>
              </section>
            )
          })
        )}

        {groups.reduce((n, g) => n + g.items.length, 0) > limit && (
          <div>
            <Button variant="secondary" onClick={() => setLimit((l) => l + PAGE)}>
              Show {PAGE} more
            </Button>
          </div>
        )}
      </div>
      <FindingDrawer finding={open} scanId={scan.id} onChanged={refresh} onClose={close} />
    </Page>
  )
}
