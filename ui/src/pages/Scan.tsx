import { CircleCheck, CircleDashed, LoaderCircle, TriangleAlert } from "lucide-react"
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react"
import { Link } from "react-router-dom"
import { SignalBand } from "@/components/SignalBand"
import { Dotted, Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { api, getToken } from "@/lib/api"
import { useConnection } from "@/lib/connection"
import {
  applyBatch, clock, countsOf, duration, emptyLive, forgetScan, rememberScan, SEVERITIES, storedScan, worstOf,
  type LiveState, type PhaseRow, type ScanEvent, type ToolRow,
} from "@/lib/live"
import { TOOL_TAG } from "@/lib/results"
import { SEV_FILL, SEV_INK, SEV_LEVEL, SEV_WORD } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty, Page } from "@/pages/Placeholder"

type StreamLink = "connecting" | "live" | "retrying" | "ended" | "gone" | "denied"

/** Follows one scan's event stream. Replays from the start, then live; reconnects with `since` after a drop. */
function useLiveScan(id: string): { live: LiveState; link: StreamLink } {
  const [live, setLive] = useState<LiveState>(emptyLive)
  const [link, setLink] = useState<StreamLink>("connecting")

  useEffect(() => {
    if (!id) return
    setLive(emptyLive())
    setLink("connecting")
    let dead = false
    let ended = false
    let received = 0 // index of the next event; the server sends them in order from `since`
    let tries = 0
    let ws: WebSocket | null = null
    let retry = 0
    let flushTimer = 0
    const queue: [number, ScanEvent][] = []

    // one render per batch, not per event: a replay can be thousands of events (a timer, not rAF, so it
    // keeps going in a background tab)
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
        ws?.send(JSON.stringify({ token: getToken() })) // first message; never in the URL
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
        tries = 0 // only a socket that delivers resets the backoff: one that opens and drops must not retry at full speed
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
          forgetScan() // the API restarted: jobs live in memory only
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
  running: { tone: "caution", word: "Running" },
  complete: { tone: "safe", word: "Complete" },
  cancelled: { tone: "plain", word: "Cancelled" },
  failed: { tone: "warn", word: "Failed" },
} as const


function Bar({ pct, label, tone = "caution", big = false }: { pct: number | null; label: string; tone?: "caution" | "done" | "warn"; big?: boolean }) {
  const fill = tone === "done" ? "bg-mute" : tone === "warn" ? "bg-paper" : "bg-primary"
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={pct === null ? undefined : Math.round(pct)}
      aria-valuetext={pct === null ? "working, no percentage reported" : undefined}
      className={cn("relative w-full overflow-hidden rounded-sm bg-line", big ? "h-3" : "h-1.5")}
    >
      {pct === null ? (
        <span className={cn("bar-indeterminate absolute inset-y-0 left-0 w-1/3", fill)} />
      ) : (
        <span className={cn("absolute inset-y-0 left-0 transition-[width] duration-300", fill)} style={{ width: `${Math.max(0, Math.min(100, pct))}%` }} />
      )}
    </div>
  )
}

function PhaseIcon({ state }: { state: PhaseRow["state"] }) {
  const cls = "size-[18px] shrink-0"
  if (state === "done") return <CircleCheck className={cn(cls, "text-safe-ink")} aria-hidden="true" />
  if (state === "errors") return <TriangleAlert className={cn(cls, "font-bold text-paper")} aria-hidden="true" />
  if (state === "running") return <LoaderCircle className={cn(cls, "animate-spin text-paper motion-reduce:animate-none")} aria-hidden="true" />
  return <CircleDashed className={cn(cls, "text-mute")} aria-hidden="true" />
}

const PHASE_WORD: Record<PhaseRow["state"], string> = { pending: "Waiting", running: "Running", done: "Done", errors: "Done with errors" }

function ToolLine({ t, scanRunning }: { t: ToolRow; scanRunning: boolean }) {
  const working = t.status === "running" && scanRunning
  // a tool still "running" when the scan has ended was stopped by the cancel or the failure
  const tag = t.status === "running" && !scanRunning ? { tone: "plain" as const, word: "Stopped" } : (TOOL_TAG[t.status] ?? { tone: "plain" as const, word: t.status })
  return (
    <li className="grid gap-1.5">
      <div className="flex items-center gap-2 text-label">
        <span className="font-semibold text-paper">{t.tool}</span>
        <Tag tone={tag.tone}>{tag.word}</Tag>
        <span className="ml-auto shrink-0 whitespace-nowrap text-mute tabular-nums">
          {t.findings !== null ? `${t.findings} found` : working && t.pct !== null ? `${Math.round(t.pct)}%` : ""}
        </span>
      </div>
      {working && <Bar pct={t.pct} label={`${t.tool} progress`} />}
      {t.detail && t.status !== "ok" && <p className="text-label text-mute">{t.detail}</p>}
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
          <li key={p.key} className="grid gap-2">
            <div className="flex items-center gap-2.5">
              <PhaseIcon state={unfinished ? "pending" : p.state} />
              <span className="font-semibold">
                <span className="text-mute">{i + 1}. </span>
                {p.label}
              </span>
              <span className="ml-auto shrink-0 text-label text-mute">
                {unfinished ? (p.state === "running" ? "Stopped" : "Not run") : PHASE_WORD[p.state]}
                {p.findings !== null && (
                  <>
                    <span aria-hidden="true" className="mx-1.5">
                      ·
                    </span>
                    {p.findings} new
                  </>
                )}
              </span>
            </div>
            {p.state === "running" && running && <Bar pct={p.pct} label={`${p.label} progress`} />}
            {p.errors.map((e, j) => (
              <p key={j} className="text-label font-bold text-paper">
                {e}
              </p>
            ))}
            {tools.length > 0 && (
              <ul className="ml-[28px] grid gap-2.5 border-l border-line pl-3">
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

function Feed({ live, running }: { live: LiveState; running: boolean }) {
  const rows = live.findings.slice(-200).reverse()
  if (!rows.length)
    return <p className="text-mute">{running ? "None yet. Findings appear here as tools report them." : "This scan found nothing."}</p>
  return (
    <ul className="grid max-h-[420px] overflow-auto" aria-label="Findings, newest first">
      {rows.map((f) => (
        <li key={f.id} className="grid grid-cols-[4.75rem_1fr] items-baseline gap-x-2 border-b border-line py-2 last:border-0">
          <span className={cn("justify-self-start rounded-sm px-1.5 py-0.5 text-label font-black uppercase leading-none tracking-[0.06em]", SEV_FILL[f.severity])}>
            {f.severity}
          </span>
          <span className="min-w-0">
            <span className="block truncate font-semibold" title={f.title}>
              {f.title}
            </span>
            <span className="block truncate text-label text-mute" title={f.location}>
              <Dotted items={[f.location, f.tool]} />
            </span>
          </span>
        </li>
      ))}
    </ul>
  )
}

function LogPanel({ live }: { live: LiveState }) {
  const box = useRef<HTMLDivElement>(null)
  const pinned = useRef(true)
  useLayoutEffect(() => {
    const el = box.current
    if (el && pinned.current) el.scrollTop = el.scrollHeight
  }, [live.log])
  return (
    <div
      ref={box}
      tabIndex={0}
      role="log"
      aria-label="Scan log"
      aria-live="off"
      onScroll={(e) => {
        const el = e.currentTarget
        pinned.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24 // follow only while at the bottom
      }}
      className="max-h-72 overflow-auto rounded-md border border-line bg-well px-3 py-2 font-mono text-label"
    >
      {live.log.length === 0 && <p className="text-mute">Waiting for output…</p>}
      {live.log.map((l, i) => (
        <p key={i} className="whitespace-pre-wrap break-words">
          <span className="text-mute">{new Date(l.ts * 1000).toLocaleTimeString([], { hour12: false })} </span>
          {l.tool && <span className="text-paper">{l.tool} </span>}
          {l.message}
        </p>
      ))}
    </div>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="min-w-0 sheet px-5 py-5" aria-label={title}>
      <h2 className="caps mb-4">{title}</h2>
      {children}
    </section>
  )
}

const LEAD = "Progress, per-tool status and findings as they arrive."

export default function Scan() {
  const { running } = useConnection()
  const [id, setId] = useState(storedScan)

  // follow a scan started from another tab, or before this screen was opened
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
      <Page title="Scan" lead={LEAD}>
        <Empty title="No scan is running">
          Start one from{" "}
          <Link to="/new" className="font-semibold text-paper underline">
            New scan
          </Link>
          ; its progress and findings appear here.
        </Empty>
      </Page>
    )
  if (link === "gone")
    return (
      <Page title="Scan" lead={LEAD}>
        <Empty title="This scan is no longer available">
          The local API restarted, so the live view of that scan is gone. Finished and cancelled scans are kept in{" "}
          <Link to="/history" className="font-semibold text-paper underline">
            History
          </Link>
          .
        </Empty>
      </Page>
    )
  if (link === "denied")
    return (
      <Page title="Scan" lead={LEAD}>
        <Empty title="The API refused the live stream">The access token was not accepted. Reload the app to connect again.</Empty>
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
    setCancelling(true) // stays until the stream reports the end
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
    <Page title="Scan" lead={LEAD}>
      <p className="sr-only" aria-live="polite">
        {announce}
      </p>
      <div className="grid gap-5">
        {loading ? (
          <SignalBand level="info" word="Loading">
            {link === "retrying" ? "Reconnecting to the local API…" : "Connecting to the scan…"}
          </SignalBand>
        ) : worst ? (
          <SignalBand level={SEV_LEVEL[worst]} word={SEV_WORD[worst]}>
            {total} {total === 1 ? "finding" : "findings"}
            {isRunning ? " so far" : ""}, worst {worst}
          </SignalBand>
        ) : (
          <SignalBand level="info" word={isRunning ? "No findings yet" : "No findings"}>
            {isRunning ? "Nothing reported so far. That does not mean the target is safe." : "No tool reported a finding."}
          </SignalBand>
        )}

        <section aria-label="Overall progress" className="grid gap-3 sheet px-5 py-5">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
            <Tag tone={tag.tone}>{tag.word}</Tag>
            <span className="min-w-0 flex-[1_1_9rem] truncate font-semibold" title={isRunning ? current?.label : live.message}>
              {isRunning ? (current?.label ?? "Starting") : live.message}
            </span>
            {isRunning && (
              <Button variant="secondary" size="sm" onClick={cancel} disabled={cancelling || loading}>
                {cancelling ? "Cancelling…" : "Cancel scan"}
              </Button>
            )}
          </div>
          <div className="flex items-center gap-3">
            <Bar pct={live.overall} label="Overall progress" big tone={isRunning ? "caution" : live.state === "failed" ? "warn" : "done"} />
            <span className="w-14 shrink-0 text-right text-title font-extrabold tabular-nums">{Math.round(live.overall)}%</span>
          </div>
          <p className="text-label text-mute tabular-nums">
            <Dotted
              items={[
                `Elapsed ${duration(elapsed)}`,
                isRunning ? (eta === null ? "Time left: estimating" : `About ${duration(eta)} left`) : null,
                link === "retrying" ? "Reconnecting…" : null,
              ]}
            />
          </p>
          {isRunning && live.message && live.message !== current?.label && (
            <p className="truncate text-label text-mute" title={live.message}>
              {live.message}
            </p>
          )}
          {live.error && <p className="font-bold text-paper">{live.error}</p>}
          {cancelError && <p className="font-bold text-paper">Cancel failed: {cancelError}</p>}
          <ul className="flex flex-wrap gap-x-5 gap-y-1 text-label tabular-nums" aria-label="Findings by severity">
            {SEVERITIES.map((s) => (
              <li key={s} className={counts[s] ? SEV_INK[s] : "text-mute"}>
                <span className="font-black">{counts[s]}</span> {s}
              </li>
            ))}
          </ul>
          {!isRunning && !loading && (
            <div className="flex flex-wrap gap-2 pt-1">
              {live.historyId !== null && (
                <Button asChild size="sm">
                  <Link to={`/results?scan=${live.historyId}`}>Open results</Link>
                </Button>
              )}
              <Button asChild variant="secondary" size="sm">
                <Link to="/new">New scan</Link>
              </Button>
            </div>
          )}
        </section>

        <div className="grid gap-5 lg:grid-cols-2">
          <Section title="Stages">
            <Stages live={live} running={isRunning} />
          </Section>
          <Section title="Findings">
            <Feed live={live} running={isRunning} />
          </Section>
        </div>

        <Section title="Log">
          <LogPanel live={live} />
        </Section>
      </div>
    </Page>
  )
}
