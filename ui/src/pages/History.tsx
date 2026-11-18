import { ArrowLeft, ArrowRight } from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent } from "react"
import { Link, useSearchParams } from "react-router-dom"
import { FindingDrawer } from "@/components/FindingDrawer"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { api, ApiError } from "@/lib/api"
import { comparable, compareVerdict, coverageLost, fixedTrusted, labelOf, type Diff, type ScanRow } from "@/lib/history"
import { duration, SEVERITIES } from "@/lib/live"
import type { FindingFull } from "@/lib/results"
import { sortFindings } from "@/lib/results"
import { SEV_INK } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Row, SevTag } from "@/pages/Results"
import { Empty, Page } from "@/pages/Placeholder"

const LEAD = "Earlier scans, and what changed between them."
const when = (s: number) => new Date(s * 1000).toLocaleString().replace(/ (AM|PM)$/, " $1") // keep AM/PM with the time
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

const MAX_IMPORT = 5 * 1024 * 1024 // the same cap as the server

/** Reads a SARIF file from the user's disk and sends it to the local API; the file is checked there, not here. */
function ImportSarif({ onDone }: { onDone: () => void }) {
  const input = useRef<HTMLInputElement>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  async function pick(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0]
    e.target.value = "" // the same file can be picked again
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
    <div className="grid gap-2">
      <div className="flex flex-wrap items-center gap-3">
        <input ref={input} type="file" accept=".sarif,.json,application/json" className="sr-only" tabIndex={-1} aria-hidden="true" onChange={pick} />
        <Button variant="secondary" size="sm" onClick={() => input.current?.click()} disabled={busy}>
          {busy ? "Importing…" : "Import SARIF file"}
        </Button>
        <span className="text-label text-mute">Results from another tool, such as CodeQL. The file stays on this computer.</span>
      </div>
      {msg && (
        <p role={msg.ok ? "status" : "alert"} className={cn("text-label", !msg.ok && "font-bold text-paper")}>
          {msg.ok ? msg.text : `Not imported: ${msg.text}`}
        </p>
      )}
    </div>
  )
}

function Counts({ counts }: { counts: Record<string, number> }) {
  return (
    <span className="flex flex-wrap gap-x-3 text-label tabular-nums">
      {SEVERITIES.filter((s) => counts[s]).map((s) => (
        <span key={s} className={cn("font-semibold", SEV_INK[s])}>
          {counts[s]} {s}
        </span>
      ))}
    </span>
  )
}

function ScanItem({ s, canCompare, onDeleted }: { s: ScanRow; canCompare: boolean; onDeleted: () => void }) {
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
  const tone = s.status === "complete" ? "plain" : s.status === "failed" ? "warn" : "caution"
  return (
    <li className="grid gap-2 sheet px-4 py-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <span className="min-w-0 break-all font-bold">{labelOf(s)}</span>
        <Tag tone={tone}>{s.status}</Tag>
        <span className="ml-auto text-label text-mute tabular-nums">#{s.id}</span>
      </div>
      <p className="text-label text-mute">
        <Dotted
          items={[
            <span key="w" className="whitespace-nowrap">{when(s.started)}</span>,
            s.profile === "imported" ? "Imported from a SARIF file" : `Profile ${s.profile}`,
            s.finished && duration(s.finished - s.started),
            s.status === "running" ? (
              <Link key="n" to="/scan" className="font-semibold text-paper underline">
                Running: watch it on Scan
              </Link>
            ) : (
              <span key="n" className="tabular-nums">{s.total} {s.total === 1 ? "finding" : "findings"}</span>
            ),
          ]}
        />
      </p>
      <Counts counts={s.counts} />
      <div className="flex flex-wrap items-center gap-2">
        <Button asChild variant="secondary" size="sm">
          <Link to={`/results?scan=${s.id}`}>Open results</Link>
        </Button>
        {s.status === "running" ? null : canCompare ? (
          <Button asChild variant="secondary" size="sm">
            <Link to={`/history?compare=${s.id}`}>Compare with earlier</Link>
          </Button>
        ) : (
          <span className="text-label text-mute">No earlier finished scan of this target</span>
        )}
        {asking ? (
          <span className="ml-auto flex items-center gap-2 text-label">
            Delete scan #{s.id}? It cannot be undone.
            <Button variant="danger" size="sm" onClick={del}>
              Delete
            </Button>
            <Button variant="ghost" size="sm" onClick={() => setAsking(false)}>
              Keep
            </Button>
          </span>
        ) : (
          <Button variant="ghost" size="sm" className="ml-auto" onClick={() => setAsking(true)} disabled={s.status === "running"}>
            Delete
          </Button>
        )}
      </div>
      {problem && (
        <p role="alert" className="text-label font-bold text-paper">
          Not deleted: {problem}
        </p>
      )}
    </li>
  )
}

function Section({ title, items, onOpen, open }: { title: string; items: FindingFull[]; onOpen: (f: FindingFull) => void; open?: boolean }) {
  if (!items.length) return null
  const list = (
    <ul>
      {sortFindings(items).map((f) => (
        <li key={f.id}>
          <Row f={f} onOpen={() => onOpen(f)} />
        </li>
      ))}
    </ul>
  )
  const head = (
    <>
      {title} <span className="text-mute tabular-nums">{items.length}</span>
    </>
  )
  return open ? (
    <section aria-label={title} className="grid gap-2">
      <h2 className="caps">{head}</h2>
      {list}
    </section>
  ) : (
    <details className="grid gap-2">
      <summary className="cursor-pointer text-title font-bold">{head}</summary>
      {list}
    </details>
  )
}

function Compare({ rows, newId, againstParam }: { rows: ScanRow[]; newId: number; againstParam: number | null }) {
  const [, setParams] = useSearchParams()
  const newer = rows.find((r) => r.id === newId)
  const options = useMemo(() => comparable(rows, newId), [rows, newId])
  const oldId = againstParam !== null && options.some((o) => o.id === againstParam) ? againstParam : options[0]?.id
  const older = rows.find((r) => r.id === oldId)
  const [diff, setDiff] = useState<Diff | null>(null)
  const [error, setError] = useState("")
  const [openF, setOpenF] = useState<FindingFull | null>(null)
  const close = useCallback(() => setOpenF(null), [])
  const [reloads, setReloads] = useState(0)
  // a suppression changes the diff: close the drawer (the finding leaves the lists) and fetch it again
  const changed = useCallback(() => {
    setOpenF(null)
    setReloads((n) => n + 1)
  }, [])

  useEffect(() => {
    if (oldId === undefined) return
    let dead = false
    setDiff(null)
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
    <Link to="/history" className="inline-flex items-center gap-1.5 justify-self-start text-label font-semibold underline">
      <ArrowLeft className="size-4" aria-hidden="true" />
      All scans
    </Link>
  )
  if (!newer || oldId === undefined || !older)
    return (
      <Page title="Compare" lead={LEAD}>
        <Empty title={newer ? "Nothing earlier to compare with" : "That scan is not in the history"}>
          {newer ? "Compare needs an earlier finished scan of the same target and source." : "It may have been deleted."} {back}
        </Empty>
      </Page>
    )
  const lost = coverageLost(older.tools, newer.tools)
  const verdict = diff ? compareVerdict(diff, newer, lost) : null
  // an escalated finding is in both scans, so the backend lists it as unchanged too
  const moved = new Set(diff?.severity_changed.map((c) => c.id))
  return (
    <Page title="Compare" lead={LEAD}>
      <div className="grid gap-5">
        {back}
        {verdict && <SignalBand level={verdict.level} word={verdict.word}>{verdict.text}</SignalBand>}
        <p className="text-label text-mute">
          <Dotted
            items={[
              <span key="l" className="break-all">{labelOf(newer)}</span>,
              <span key="n" className="whitespace-nowrap">Newer #{newer.id} {when(newer.started)}</span>,
              <span key="o" className="whitespace-nowrap">Older #{older.id} {when(older.started)}</span>,
            ]}
          />
        </p>
        {options.length > 1 && (
          <div className="grid max-w-md gap-1">
            <label htmlFor="against" className="text-label font-semibold">
              Compare with
            </label>
            <select
              id="against"
              value={oldId}
              onChange={(e) => setParams({ compare: String(newId), against: e.target.value })}
              className="h-9 min-w-0 rounded-md border border-field bg-well px-3 text-body text-paper hover:border-mute"
            >
              {options.map((o) => (
                <option key={o.id} value={o.id}>
                  #{o.id} · {when(o.started)} · {o.total} findings
                </option>
              ))}
            </select>
          </div>
        )}
        {error && (
          <p role="alert" className="font-bold text-paper">
            {error}
          </p>
        )}
        {!diff && !error && <p role="status" className="text-mute">Comparing…</p>}
        {diff && (
          <>
            <Section title="New" items={diff.new_findings} onOpen={setOpenF} open />
            {diff.severity_changed.length > 0 && (
              <section aria-label="Severity changed" className="grid gap-2">
                <h2 className="text-title font-bold">
                  Severity changed <span className="text-mute tabular-nums">{diff.severity_changed.length}</span>
                </h2>
                <ul>
                  {diff.severity_changed.map((c) => (
                    <li key={c.id} className="flex flex-wrap items-center gap-2 border-b border-line px-1 py-2">
                      <SevTag s={c.from} />
                      <ArrowRight className="size-4 text-mute" aria-hidden="true" />
                      <span className="sr-only">to</span>
                      <SevTag s={c.to} />
                      <span className="min-w-0 break-words font-semibold">{c.title}</span>
                    </li>
                  ))}
                </ul>
              </section>
            )}
            <Section title={fixedTrusted(newer, lost) ? "Fixed" : "Gone"} items={diff.fixed} onOpen={setOpenF} open />
            <Section title="Unchanged" items={diff.unchanged.filter((f) => !moved.has(f.id))} onOpen={setOpenF} />
            {!diff.new_findings.length && !diff.fixed.length && !diff.unchanged.length && (
              <Empty title="Neither scan has findings">Nothing to compare.</Empty>
            )}
            {!!diff.suppressed && (
              <p className="text-label text-mute">
                {diff.suppressed} suppressed {diff.suppressed === 1 ? "finding is" : "findings are"} left out. Undo a suppression from the scan's results.
              </p>
            )}
          </>
        )}
      </div>
      {/* a fixed finding exists only in the older scan, every other one in the newer */}
      <FindingDrawer
        finding={openF}
        scanId={openF && diff?.fixed.some((f) => f.id === openF.id) ? oldId : newId}
        onChanged={changed}
        onClose={close}
      />
    </Page>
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
          <button type="button" onClick={reload} className="font-semibold text-paper underline">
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
    <Page title="History" lead={LEAD}>
      <div className="grid gap-4">
        <ImportSarif onDone={reload} />
        {rows.length === 0 ? (
          <Empty title="No scans yet">
            Finished scans are listed here, newest first.{" "}
            <Link to="/new" className="font-semibold text-paper underline">
              Start a scan
            </Link>
            .
          </Empty>
        ) : (
          <ul className="grid gap-3">
            {rows.map((s) => (
              <ScanItem key={s.id} s={s} canCompare={comparable(rows, s.id).length > 0} onDeleted={() => {
                reload()
                document.querySelector<HTMLElement>("main h1")?.focus() // the deleted item held focus
              }} />
            ))}
          </ul>
        )}
      </div>
    </Page>
  )
}
