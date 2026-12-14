import { ArrowDown, Check, CircleCheck, CircleDashed, Copy, LoaderCircle, Search, ShieldAlert, Square, Terminal, TriangleAlert } from "lucide-react"
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react"
import { Link } from "react-router-dom"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { api, getToken } from "@/lib/api"
import { useConnection } from "@/lib/connection"
import {
  applyBatch, clock, countsOf, duration, emptyLive, forgetScan, rememberScan, SEVERITIES, storedScan, worstOf,
  type LiveState, type LogLevel, type PhaseRow, type ScanEvent, type ToolRow,
} from "@/lib/live"
import { TOOL_TAG } from "@/lib/results"
import { SEV_BAR, SEV_INK, SEV_LEVEL, SEV_SOFT, SEV_WORD } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty, Page, useScreenHeading } from "@/pages/Placeholder"

type StreamLink = "connecting" | "live" | "retrying" | "ended" | "gone" | "denied"

function useLiveScan(id: string): { live: LiveState; link: StreamLink } {
  const [live, setLive] = useState<LiveState>(emptyLive)
  const [link, setLink] = useState<StreamLink>("connecting")

  useEffect(() => {
    if (!id) return
    setLive(emptyLive())
    setLink("connecting")
    let dead = false
    let ended = false
    let received = 0
    let tries = 0
    let ws: WebSocket | null = null
    let retry = 0
    let flushTimer = 0
    const queue: [number, ScanEvent][] = []

    const flush = () => {
      flushTimer = 0
      const batch = queue.splice(0)
      if (!dead) setLive((s) => applyBatch(s, batch))
    }

    const open = () => {
      const proto = location.protocol === "https:" ? "wss" : "ws"
      ws = new WebSocket(`${proto}://${location.host}/api/scans/${encodeURIComponent(id)}/stream?since=${received}`)
      ws.onopen = () => {
        if (dead) return
        ws?.send(JSON.stringify({ token: getToken() }))
        setLink("live")
      }
      ws.onmessage = (m) => {
        if (dead) return
        let ev: ScanEvent
        try {
          ev = JSON.parse(String(m.data))
        } catch {
          return
        }
        tries = 0
        if (ev.type === "end") {
          ended = true
          queue.push([-1, ev])
        } else queue.push([received++, ev])
        if (!flushTimer) flushTimer = window.setTimeout(flush, 80)
      }
      ws.onclose = (e) => {
        if (dead) return
        if (ended) setLink("ended")
        else if (e.code === 4404) {
          forgetScan()
          setLink("gone")
        } else if (e.code === 4401 || e.code === 4403) setLink("denied")
        else {
          setLink("retrying")
          retry = window.setTimeout(open, Math.min(10000, 500 * 2 ** tries++))
        }
      }
    }
    open()

    return () => {
      dead = true
      window.clearTimeout(retry)
      window.clearTimeout(flushTimer)
      ws?.close()
    }
  }, [id])

  return { live, link }
}

function useNow(ticking: boolean): number {
  const [now, setNow] = useState(Date.now)
  useEffect(() => {
    if (!ticking) return
    const t = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(t)
  }, [ticking])
  return now
}

const STATE_TAG = {
  running: { tone: "accent", word: "Running" },
  complete: { tone: "safe", word: "Complete" },
  cancelled: { tone: "plain", word: "Cancelled" },
  failed: { tone: "warn", word: "Failed" },
} as const

function Bar({ pct, label, tone = "active", big = false }: { pct: number | null; label: string; tone?: "active" | "done" | "warn"; big?: boolean }) {
  const fill = tone === "done" ? "bg-safe-ink" : tone === "warn" ? "bg-danger-ink" : "bg-primary"
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct === null ? undefined : Math.round(pct)}
      aria-valuetext={pct === null ? "working, no percentage reported" : undefined}
      className={cn("relative w-full overflow-hidden rounded-full bg-surface", big ? "h-2.5" : "h-1.5")}
    >
      {pct === null ? (
        <span className={cn("bar-indeterminate absolute inset-y-0 left-0 w-1/3 rounded-full", fill)} />
      ) : (
        <span
          className={cn("absolute inset-y-0 left-0 rounded-full transition-[width] duration-300", fill)}
          style={{ width: `${Math.max(0, Math.min(100, pct))}%` }}
        />
      )}
    </div>
  )
}

function PhaseIcon({ state }: { state: PhaseRow["state"] }) {
  const cls = "size-[18px] shrink-0"
  if (state === "done") return <CircleCheck className={cn(cls, "text-safe-ink")} aria-hidden="true" />
  if (state === "errors") return <TriangleAlert className={cn(cls, "text-caution-ink")} aria-hidden="true" />
  if (state === "running") return <LoaderCircle className={cn(cls, "animate-spin text-primary-ink motion-reduce:animate-none")} aria-hidden="true" />
  return <CircleDashed className={cn(cls, "text-mute")} aria-hidden="true" />
}

const PHASE_WORD: Record<PhaseRow["state"], string> = { pending: "Waiting", running: "Running", done: "Done", errors: "Done with errors" }

function ToolLine({ t, scanRunning }: { t: ToolRow; scanRunning: boolean }) {
  const working = t.status === "running" && scanRunning
  const tag = t.status === "running" && !scanRunning ? { tone: "plain" as const, word: "Stopped" } : (TOOL_TAG[t.status] ?? { tone: "plain" as const, word: t.status })
  return (
    <li className="well grid gap-1.5 px-3 py-2">
      <div className="flex items-center gap-2 text-label">
        <span className="font-semibold text-paper">{t.tool}</span>
        <Tag tone={tag.tone}>{tag.word}</Tag>
        <span className="ml-auto shrink-0 whitespace-nowrap font-mono text-mute tabular-nums">
          {t.findings !== null ? `${t.findings} found` : working && t.pct !== null ? `${Math.round(t.pct)}%` : ""}
        </span>
      </div>
      {working && <Bar pct={t.pct} label={`${t.tool} progress`} />}
      {t.detail && <p className="break-words text-label text-mute">{t.detail}</p>}
    </li>
  )
}

function Stages({ live, running }: { live: LiveState; running: boolean }) {
  if (!live.phases.length)
    return <p className="text-mute">{running ? "Planning the scan…" : "No phase ran for this target."}</p>
  return (
    <ol className="grid gap-4">
      {live.phases.map((p, i) => {
        const tools = live.tools.filter((t) => t.phase === p.key)
        const unfinished = !running && (p.state === "running" || p.state === "pending")
        return (
          <li key={p.key} className="grid gap-2.5">
            <div className="flex items-center gap-2.5">
              <PhaseIcon state={unfinished ? "pending" : p.state} />
              <span className="font-semibold text-paper">
                <span className="mr-1.5 font-mono text-label text-mute">{String(i + 1).padStart(2, "0")}</span>
                {p.label}
              </span>
              <span className="ml-auto shrink-0 text-label text-mute tabular-nums">
                {unfinished ? (p.state === "running" ? "Stopped" : "Not run") : PHASE_WORD[p.state]}
                {p.findings !== null && (
                  <>
                    <span aria-hidden="true" className="mx-1.5 opacity-60">
                      ·
                    </span>
                    <span className="text-paper">{p.findings} new</span>
                  </>
                )}
              </span>
            </div>
            {p.state === "running" && running && <Bar pct={p.pct} label={`${p.label} progress`} />}
            {p.errors.map((e, j) => (
              <p key={j} className="text-label font-medium text-danger-ink">
                {e}
              </p>
            ))}
            {tools.length > 0 && (
              <ul className="ml-2 grid gap-2 border-l border-line pl-4">
                {tools.map((t) => (
                  <ToolLine key={t.tool} t={t} scanRunning={running} />
                ))}
              </ul>
            )}
          </li>
        )
      })}
    </ol>
  )
}

const FEED_CAP = 200

function Feed({ live, running }: { live: LiveState; running: boolean }) {
  const rows = live.findings.slice(-FEED_CAP).reverse()
  if (!rows.length)
    return <p className="p-5 text-mute">{running ? "None yet. Findings stream in live as scanners report them." : "This scan found nothing."}</p>
  return (
    <ul className="divide-y divide-line" aria-label="Findings, newest first">
      {rows.map((f) => (
        <li key={f.id} className="grid grid-cols-[4.5rem_1fr] items-baseline gap-x-3 px-5 py-3">
          <span className={cn("w-[4.5rem] rounded-sm px-1.5 py-0.5 text-center text-[10.5px] font-extrabold uppercase leading-tight tracking-[0.06em]", SEV_SOFT[f.severity])}>
            {f.severity}
          </span>
          <span className="min-w-0">
            <span className="block truncate font-semibold text-paper" title={f.title}>
              {f.title}
            </span>
            <span className="mt-0.5 block truncate font-mono text-[11.5px] text-mute" title={f.location}>
              <Dotted items={[f.location, f.tool]} />
            </span>
          </span>
        </li>
      ))}
      {live.findings.length > FEED_CAP && (
        <li className="px-5 py-3 text-label text-mute">
          Showing the newest {FEED_CAP} of {live.findings.length}. Open the scan when it ends to see all of them.
        </li>
      )}
    </ul>
  )
}

const LOG_TONE: Record<LogLevel, string> = {
  info: "text-paper",
  ok: "text-safe-ink",
  warn: "text-caution-ink",
  error: "text-danger-ink",
}

function LogPanel({ live }: { live: LiveState }) {
  const box = useRef<HTMLDivElement>(null)
  const [pinned, setPinned] = useState(true)
  const pinnedRef = useRef(true)
  const [query, setQuery] = useState("")
  const [issuesOnly, setIssuesOnly] = useState(false)
  const [copied, setCopied] = useState(false)

  const issueCount = useMemo(
    () => live.log.filter((l) => l.level === "warn" || l.level === "error").length,
    [live.log],
  )

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    return live.log.filter((l) => {
      if (issuesOnly && l.level !== "warn" && l.level !== "error") return false
      if (q && !l.message.toLowerCase().includes(q) && !l.tool.toLowerCase().includes(q)) return false
      return true
    })
  }, [live.log, query, issuesOnly])

  useLayoutEffect(() => {
    const el = box.current
    if (el && pinnedRef.current) el.scrollTop = el.scrollHeight
  }, [visible])

  async function copyLog() {
    const text = visible
      .map((l) => {
        const ts = new Date(l.ts * 1000).toLocaleTimeString([], { hour12: false })
        return `${ts} ${l.tool ? `[${l.tool}] ` : ""}${l.message}`
      })
      .join("\n")
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    } catch {
      setCopied(false)
    }
  }

  function jumpToLatest() {
    pinnedRef.current = true
    setPinned(true)
    if (box.current) box.current.scrollTop = box.current.scrollHeight
  }

  return (
    <div className="flex h-full min-h-0 flex-col bg-well">
      <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-line bg-ground/60 px-3 py-2 text-label">
        <div className="relative min-w-[10rem] flex-1">
          <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-mute" aria-hidden="true" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter log by tool or text…"
            aria-label="Filter engine log"
            className="h-7 w-full rounded-md border border-line-strong bg-surface pl-8 pr-2.5 text-label text-paper placeholder:text-mute/75 focus:border-primary focus:outline-none"
          />
        </div>
        <div role="group" aria-label="Log severity filter" className="inline-flex rounded-md border border-line-strong bg-surface p-0.5">
          <button
            type="button"
            aria-pressed={!issuesOnly}
            onClick={() => setIssuesOnly(false)}
            className={cn(
              "cursor-pointer rounded px-2 py-0.5 text-[11px] font-semibold transition-colors",
              !issuesOnly ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
            )}
          >
            All ({live.log.length})
          </button>
          <button
            type="button"
            aria-pressed={issuesOnly}
            onClick={() => setIssuesOnly(true)}
            className={cn(
              "cursor-pointer rounded px-2 py-0.5 text-[11px] font-semibold transition-colors",
              issuesOnly ? "bg-select text-caution-ink" : "text-mute hover:text-paper",
            )}
          >
            Issues ({issueCount})
          </button>
        </div>
        <Button type="button" variant="secondary" size="sm" className="h-7 px-2 text-[11px]" onClick={copyLog} disabled={visible.length === 0}>
          {copied ? <Check className="size-3" aria-hidden="true" /> : <Copy className="size-3" aria-hidden="true" />}
          {copied ? "Copied" : "Copy"}
        </Button>
        {!pinned && (
          <Button type="button" variant="secondary" size="sm" className="h-7 px-2 text-[11px]" onClick={jumpToLatest}>
            <ArrowDown className="size-3" aria-hidden="true" />
            Latest
          </Button>
        )}
      </div>
      <div
        ref={box}
        tabIndex={0}
        role="log"
        aria-label="Scan log"
        aria-live="off"
        onScroll={(e) => {
          const el = e.currentTarget
          const atBottom = el.scrollHeight - el.scrollTop - el.clientHeight < 24
          pinnedRef.current = atBottom
          setPinned(atBottom)
        }}
        className="min-h-[20rem] max-h-96 flex-1 overflow-auto px-4 py-3 font-mono text-label leading-relaxed lg:max-h-none"
      >
        {live.log.length === 0 ? (
          <p className="text-mute">Waiting for scanner output…</p>
        ) : visible.length === 0 ? (
          <p className="text-mute">No log lines match your filter.</p>
        ) : (
          visible.map((l, i) => (
            <p key={i} className="whitespace-pre-wrap break-words py-[1px]">
              <span className="text-mute">{new Date(l.ts * 1000).toLocaleTimeString([], { hour12: false })} </span>
              {l.tool && <span className="font-semibold text-primary-ink">[{l.tool}] </span>}
              <span className={LOG_TONE[l.level]}>{l.message}</span>
            </p>
          ))
        )}
      </div>
    </div>
  )
}

const LEAD = "Live scanner stages, streaming findings, and local engine output."

export default function Scan() {
  const h1 = useScreenHeading("Live scan")
  const { running } = useConnection()
  const [id, setId] = useState(storedScan)
  const [rightTab, setRightTab] = useState<"findings" | "log">("findings")

  useEffect(() => {
    if (running?.id && running.id !== id) {
      rememberScan(running.id)
      setId(running.id)
    }
  }, [running?.id, id])

  const { live, link } = useLiveScan(id)
  const isRunning = live.state === "running" && !live.ended
  const now = useNow(isRunning && link === "live")
  const [cancelling, setCancelling] = useState(false)
  const [cancelError, setCancelError] = useState("")
  useEffect(() => setCancelling(false), [id])

  if (!id)
    return (
      <Page title="Live scan" lead={LEAD}>
        <Empty title="No scan is running">
          Start one from{" "}
          <Link to="/new" className="font-semibold text-primary-ink underline">
            New scan
          </Link>
          ; its progress and findings appear here in real time.
        </Empty>
      </Page>
    )
  if (link === "gone")
    return (
      <Page title="Live scan" lead={LEAD}>
        <Empty title="This scan is no longer available">
          The local API restarted, so the live view of that scan is gone. Finished and cancelled scans are kept in{" "}
          <Link to="/scans" className="font-semibold text-primary-ink underline">
            Scans
          </Link>
          .
        </Empty>
      </Page>
    )
  if (link === "denied")
    return (
      <Page title="Live scan" lead={LEAD}>
        <Empty title="The API refused the live stream" kind="problem">
          The access token was not accepted. Reload the app to connect again.
        </Empty>
      </Page>
    )

  const counts = countsOf(live)
  const total = live.findings.length
  const worst = worstOf(counts)
  const { elapsed, eta } = clock(live, now)
  const tag = STATE_TAG[live.state]
  const current = live.phases.find((p) => p.state === "running")
  const loading = live.count === 0

  async function cancel() {
    setCancelling(true)
    setCancelError("")
    try {
      await api(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" })
    } catch (e) {
      setCancelling(false)
      setCancelError((e as Error).message || "The local API did not answer.")
    }
  }

  const announce = loading ? "" : isRunning ? (current ? `Running: ${current.label}` : "") : `Scan ${tag.word.toLowerCase()}, ${total} findings`

  return (
    <div className="flex min-h-full flex-col lg:h-full lg:overflow-hidden">
      <p className="sr-only" aria-live="polite">
        {announce}
      </p>

      {/* Pinned Top Header + Progress Strip */}
      <header className="shrink-0 border-b border-line bg-panel px-4 py-4 sm:px-6">
        <div className="mx-auto grid w-full max-w-[1680px] gap-3.5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3">
              <h1 ref={h1} tabIndex={-1} className="text-[19px] font-bold tracking-[-0.02em] text-paper focus:outline-none">
                Live scan
              </h1>
              <Tag tone={tag.tone}>{tag.word}</Tag>
              <span className="truncate text-label font-medium text-mute" title={isRunning ? current?.label : live.message}>
                {isRunning ? (current?.label ?? "Starting scan") : live.message}
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="mr-2 font-mono text-label text-mute tabular-nums">
                <Dotted
                  items={[
                    `Elapsed ${duration(elapsed)}`,
                    isRunning ? (eta === null ? "Estimating ETA" : `~${duration(eta)} left`) : null,
                    link === "retrying" ? "Reconnecting…" : null,
                  ]}
                />
              </span>
              {isRunning ? (
                <Button variant="secondary" size="sm" onClick={cancel} disabled={cancelling || loading}>
                  <Square className="size-3.5" aria-hidden="true" />
                  {cancelling ? "Cancelling…" : "Cancel scan"}
                </Button>
              ) : !loading ? (
                <>
                  {live.historyId !== null && (
                    <Button asChild size="sm">
                      <Link to={`/scans/${live.historyId}`}>Open scan</Link>
                    </Button>
                  )}
                  <Button asChild variant="secondary" size="sm">
                    <Link to="/new">New scan</Link>
                  </Button>
                </>
              ) : null}
            </div>
          </div>

          <div className="flex items-center gap-3.5">
            <Bar pct={live.overall} label="Overall progress" big tone={isRunning ? "active" : live.state === "failed" ? "warn" : "done"} />
            <span className="w-11 shrink-0 text-right font-mono text-title font-bold tabular-nums text-paper">{Math.round(live.overall)}%</span>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            {loading ? (
              <SignalBand level="info" word="Connecting" className="py-1.5">
                {link === "retrying" ? "Reconnecting to local API…" : "Connecting to event stream…"}
              </SignalBand>
            ) : worst ? (
              <SignalBand level={SEV_LEVEL[worst]} word={SEV_WORD[worst]} className="py-1.5">
                {total} {total === 1 ? "finding" : "findings"}
                {isRunning ? " so far" : ""}
              </SignalBand>
            ) : (
              <SignalBand level={isRunning ? "info" : "safe"} word={isRunning ? "Scanning" : "Clean"} className="py-1.5">
                {isRunning ? "No findings reported yet." : "No tool reported a finding."}
              </SignalBand>
            )}

            <ul className="flex flex-wrap items-center gap-x-4 gap-y-1 text-label tabular-nums" aria-label="Findings by severity">
              {SEVERITIES.map((s) => (
                <li key={s} className="flex items-baseline gap-1">
                  <span className={cn("font-extrabold", counts[s] ? SEV_INK[s] : "text-mute")}>{counts[s]}</span>
                  <span className="text-[11px] font-bold uppercase tracking-[0.06em] text-mute">{s}</span>
                </li>
              ))}
            </ul>
          </div>

          {total > 0 && (
            <div className="flex h-1 w-full gap-0.5 overflow-hidden rounded-full bg-surface" aria-hidden="true">
              {SEVERITIES.filter((s) => counts[s] > 0).map((s) => (
                <div key={s} className={cn("h-full transition-all duration-300", SEV_BAR[s])} style={{ width: `${(counts[s] / total) * 100}%` }} />
              ))}
            </div>
          )}

          {live.error && <p className="text-label font-semibold text-danger-ink">{live.error}</p>}
          {cancelError && <p className="text-label font-semibold text-danger-ink">Cancel failed: {cancelError}</p>}
        </div>
      </header>

      {/* Single-Viewport Two-Pane Live Workbench */}
      <div className="mx-auto grid min-h-0 w-full max-w-[1680px] flex-1 lg:grid-cols-[minmax(20rem,0.85fr)_minmax(0,1.15fr)]">
        {/* Left Pane: Stages & Per-tool Progress */}
        <section aria-label="Stages" className="flex min-h-0 flex-col border-b border-line lg:border-b-0 lg:border-r">
          <div className="flex shrink-0 items-center justify-between border-b border-line bg-ground/70 px-5 py-2.5">
            <h2 className="caps text-paper">Stages</h2>
            <span className="font-mono text-label text-mute tabular-nums">{live.phases.length} stages</span>
          </div>
          <div className="min-h-0 flex-1 p-5 lg:overflow-y-auto">
            <Stages live={live} running={isRunning} />
          </div>
        </section>

        {/* Right Pane: Tabbed Findings Stream / Engine Log */}
        <section aria-label="Live stream" className="flex min-h-0 flex-col bg-panel">
          <div role="tablist" aria-label="Live output view" className="flex shrink-0 items-center gap-1 border-b border-line bg-ground/70 px-4 py-2">
            <button
              type="button"
              role="tab"
              aria-selected={rightTab === "findings"}
              onClick={() => setRightTab("findings")}
              className={cn(
                "inline-flex cursor-pointer items-center gap-2 rounded-md px-3 py-1.5 text-label font-semibold transition-colors",
                rightTab === "findings" ? "bg-select text-primary-ink" : "text-mute hover:bg-surface hover:text-paper",
              )}
            >
              <ShieldAlert className="size-3.5" aria-hidden="true" />
              Findings
              <span className="font-mono text-[11px] tabular-nums opacity-85">{total}</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={rightTab === "log"}
              onClick={() => setRightTab("log")}
              className={cn(
                "inline-flex cursor-pointer items-center gap-2 rounded-md px-3 py-1.5 text-label font-semibold transition-colors",
                rightTab === "log" ? "bg-select text-primary-ink" : "text-mute hover:bg-surface hover:text-paper",
              )}
            >
              <Terminal className="size-3.5" aria-hidden="true" />
              Engine log
              <span className="font-mono text-[11px] tabular-nums opacity-85">{live.log.length}</span>
            </button>
          </div>
          <div className={cn("min-h-0 flex-1", rightTab === "findings" ? "lg:overflow-y-auto" : "overflow-hidden")}>
            {rightTab === "findings" ? <Feed live={live} running={isRunning} /> : <LogPanel live={live} />}
          </div>
        </section>
      </div>
    </div>
  )
}
