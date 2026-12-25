import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate } from "react-router-dom"
import { Tag } from "@/components/Tag"
import { api } from "@/lib/api"
import { SEVERITIES, type Severity } from "@/lib/live"
import { cn } from "@/lib/utils"
import { Empty } from "@/pages/Placeholder"

export interface TrendPoint {
  id: number
  started: number
  finished: number | null
  profile: string
  target_url: string
  source_path: string
  project_id?: number | null
  counts: Record<Severity, number>
  total_open: number
  suppressed_count: number
  verdict: "ready" | "not_ready" | "incomplete" | "running" | "failed"
  tools_broken: number
}

type TrendVerdict = TrendPoint["verdict"]
type TagTone = "plain" | "caution" | "warn" | "safe" | "accent"
type TrendResponse =
  | TrendPoint[]
  | { points?: TrendPoint[]; trends?: TrendPoint[]; items?: TrendPoint[] }

const VERDICT_META: Record<TrendVerdict, { symbol: string; word: string; upper: string; tone: TagTone; fill: string; ink: string }> = {
  ready: { symbol: "✓", word: "Ready", upper: "READY", tone: "safe", fill: "var(--safe)", ink: "var(--safe-fg)" },
  not_ready: { symbol: "✕", word: "Not ready", upper: "NOT READY", tone: "warn", fill: "var(--danger)", ink: "var(--danger-fg)" },
  incomplete: { symbol: "!", word: "Incomplete", upper: "INCOMPLETE", tone: "caution", fill: "var(--caution)", ink: "var(--caution-fg)" },
  running: { symbol: "…", word: "Running", upper: "RUNNING", tone: "accent", fill: "var(--primary)", ink: "var(--primary-fg)" },
  failed: { symbol: "✕", word: "Failed", upper: "FAILED", tone: "warn", fill: "var(--danger)", ink: "var(--danger-fg)" },
}

const SEV_LINE: Record<Severity, string> = {
  Critical: "var(--danger-ink)",
  High: "var(--warn-ink)",
  Medium: "var(--caution-ink)",
  Low: "var(--notice-ink)",
  Info: "var(--info-ink)",
}

const VIEW_W = 860
const VIEW_H = 304
const LEFT = 48
const RIGHT = 24
const PLOT_W = VIEW_W - LEFT - RIGHT
const PLOT_TOP = 24
const PLOT_H = 184
const PLOT_BOTTOM = PLOT_TOP + PLOT_H
const DATE_Y = 226
const TIMELINE_TOP = 242
const TIMELINE_Y = 268
const TIMELINE_BOTTOM = 296

const num = (v: number | undefined | null): number => (typeof v === "number" && Number.isFinite(v) ? v : 0)
const openTotal = (p: TrendPoint): number => SEVERITIES.reduce((n, s) => n + num(p.counts?.[s]), 0)
const severityCount = (p: TrendPoint, s: Severity): number => num(p.counts?.[s])
/** The backend may send a count or the names of tools that did not run; show a count either way. */
function brokenToolCount(p: TrendPoint): number {
  const raw: unknown = p.tools_broken
  return Array.isArray(raw) ? raw.length : num(raw as number)
}
const metaOf = (v: TrendVerdict) => VERDICT_META[v] ?? VERDICT_META.incomplete
const whenFull = (s: number) => new Date(s * 1000).toLocaleString().replace(/ (AM|PM)$/, "\u00a0$1")
const whenShort = (s: number) => new Date(s * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" })

function pointsFrom(res: TrendResponse): TrendPoint[] {
  const list = Array.isArray(res) ? res : (res.points ?? res.trends ?? res.items ?? [])
  return [...list].sort((a, b) => a.started - b.started || a.id - b.id)
}

/** Smallest integer tick step producing at most four intervals above the data. */
function niceStep(raw: number): number {
  if (raw <= 1) return 1
  const mag = Math.pow(10, Math.floor(Math.log10(raw)))
  const norm = raw / mag
  const nice = norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 3 ? 3 : norm <= 5 ? 5 : 10
  return Math.max(1, nice * mag)
}

function linePath(pts: { x: number; y: number }[]): string {
  return pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(2)} ${p.y.toFixed(2)}`).join(" ")
}

function DeltaText({ delta, neutral = false }: { delta: number; neutral?: boolean }) {
  const text = delta > 0 ? `+${delta}` : delta < 0 ? `−${Math.abs(delta)}` : "0"
  const spoken = delta === 0 ? "unchanged since first run" : `${delta > 0 ? "up" : "down"} ${Math.abs(delta)} since first run`
  const cls =
    delta === 0 ? "text-mute" : neutral ? "text-paper" : delta > 0 ? "text-danger-ink" : "text-safe-ink"
  return (
    <span className={cn("font-mono text-[11px] font-bold tabular-nums", cls)} title={spoken} aria-label={spoken}>
      {text}
    </span>
  )
}

function TrendLegend({ points }: { points: TrendPoint[] }) {
  const first = points[0]
  const latest = points[points.length - 1]
  const suppressedDelta = num(latest.suppressed_count) - num(first.suppressed_count)
  return (
    <div className="grid gap-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="caps">Latest count and change vs first run</h3>
        <p className="text-[11px] text-mute tabular-nums">
          First <span className="font-mono font-semibold text-paper">#{first.id}</span> → Latest{" "}
          <span className="font-mono font-semibold text-paper">#{latest.id}</span>
        </p>
      </div>
      <ul className="flex flex-wrap items-center gap-x-4 gap-y-2" aria-label="Open findings by severity in the latest run, compared with the first run">
        {SEVERITIES.map((s) => {
          const now = severityCount(latest, s)
          const delta = now - severityCount(first, s)
          return (
            <li key={s} className="flex items-center gap-1.5 text-label" aria-label={`${s}: ${now} open, ${delta === 0 ? "unchanged" : `${delta > 0 ? "up" : "down"} ${Math.abs(delta)}`} from first run`}>
              <span className="inline-block h-0.5 w-5 rounded-full" style={{ background: SEV_LINE[s] }} aria-hidden="true" />
              <span className="font-semibold" style={{ color: SEV_LINE[s] }}>
                {s}
              </span>
              <span className="font-mono font-bold text-paper tabular-nums">{now}</span>
              <DeltaText delta={delta} />
            </li>
          )
        })}
        <li
          className="flex items-center gap-1.5 text-label"
          aria-label={`Suppressed: ${num(latest.suppressed_count)}, ${suppressedDelta === 0 ? "unchanged" : `${suppressedDelta > 0 ? "up" : "down"} ${Math.abs(suppressedDelta)}`} from first run`}
        >
          <span className="inline-block w-5 border-t-2 border-dashed" style={{ borderColor: "var(--paper)" }} aria-hidden="true" />
          <span className="font-semibold text-paper">Suppressed</span>
          <span className="font-mono font-bold text-paper tabular-nums">{num(latest.suppressed_count)}</span>
          <DeltaText delta={suppressedDelta} neutral />
        </li>
      </ul>
    </div>
  )
}

interface ChartGeometry {
  xs: number[]
  bands: { x: number; width: number }[]
  ticks: { value: number; y: number }[]
  series: { x: number; y: number; value: number }[][]
  suppressed: { x: number; y: number; value: number }[]
  labelIndices: number[]
}

function buildChart(points: TrendPoint[]): ChartGeometry {
  const n = points.length
  const xs = points.map((_, i) => LEFT + (n <= 1 ? PLOT_W / 2 : (i / (n - 1)) * PLOT_W))
  const bands = xs.map((x, i) => {
    const start = i === 0 ? LEFT : (xs[i - 1] + x) / 2
    const end = i === n - 1 ? LEFT + PLOT_W : (x + xs[i + 1]) / 2
    return { x: start, width: Math.max(0, end - start) }
  })
  const rawMax = Math.max(
    1,
    ...points.flatMap((p) => [...SEVERITIES.map((s) => severityCount(p, s)), num(p.suppressed_count)]),
  )
  const step = niceStep(rawMax / 4)
  const yMax = step * 4
  const yAt = (v: number) => PLOT_BOTTOM - (Math.min(Math.max(v, 0), yMax) / yMax) * PLOT_H
  const ticks = [0, 1, 2, 3, 4].map((k) => ({ value: k * step, y: yAt(k * step) }))
  const series = SEVERITIES.map((s) => points.map((p, i) => ({ x: xs[i], y: yAt(severityCount(p, s)), value: severityCount(p, s) })))
  const suppressed = points.map((p, i) => ({ x: xs[i], y: yAt(num(p.suppressed_count)), value: num(p.suppressed_count) }))
  const labelCount = Math.min(n, 7)
  const labelIndices = [...new Set(Array.from({ length: labelCount }, (_, k) => Math.round((k * (n - 1)) / Math.max(1, labelCount - 1))))]
  return { xs, bands, ticks, series, suppressed, labelIndices }
}

function TrendChart({ points, scanId }: { points: TrendPoint[]; scanId: number }) {
  const nav = useNavigate()
  const [activeIndex, setActiveIndex] = useState<number | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const chart = useMemo(() => buildChart(points), [points])

  useEffect(() => {
    setActiveIndex(null)
  }, [points])

  const openScan = useCallback(
    (id: number) => {
      nav(`/scans/${id}`)
    },
    [nav],
  )

  const currentIndex = points.findIndex((p) => p.id === scanId)
  const active = activeIndex !== null ? points[activeIndex] ?? null : null
  const activeMeta = active ? metaOf(active.verdict) : null
  const tipLeft = activeIndex !== null ? Math.min(82, Math.max(18, (chart.xs[activeIndex] / VIEW_W) * 100)) : 50
  const first = points[0]
  const last = points[points.length - 1]

  const onLeave = () => {
    if (!svgRef.current?.contains(document.activeElement)) setActiveIndex(null)
  }

  return (
    <div className="overflow-x-auto rounded-lg border border-line bg-well/60">
      <div className="relative mx-auto min-w-[640px] max-w-[1080px] p-1.5">
        {active && activeMeta && (
          <div
            id="trend-tooltip"
            role="tooltip"
            className="pointer-events-none absolute top-2.5 z-20 w-max min-w-[13rem] max-w-[16.5rem] rounded-md border border-line-strong bg-panel/95 px-3 py-2.5 text-label shadow-xl backdrop-blur-sm"
            style={{ left: `${tipLeft}%`, transform: "translateX(-50%)" }}
          >
            <div className="flex items-center justify-between gap-3">
              <span className="font-mono text-label font-bold text-paper">Run #{active.id}</span>
              <Tag tone={activeMeta.tone}>
                {activeMeta.symbol} {activeMeta.upper}
              </Tag>
            </div>
            <p className="mt-0.5 text-[11px] text-mute">{whenFull(active.started)}</p>
            <dl className="mt-2 grid grid-cols-2 gap-x-3 gap-y-0.5 tabular-nums">
              <div className="col-span-2 flex justify-between border-b border-line pb-1">
                <dt className="text-mute">Open findings</dt>
                <dd className="font-mono font-bold text-paper">{openTotal(active)}</dd>
              </div>
              {SEVERITIES.map((s) => (
                <div key={s} className="flex justify-between">
                  <dt style={{ color: SEV_LINE[s] }}>{s}</dt>
                  <dd className="font-mono font-semibold text-paper">{severityCount(active, s)}</dd>
                </div>
              ))}
              <div className="col-span-2 mt-1 flex justify-between border-t border-line pt-1">
                <dt className="text-mute">Suppressed</dt>
                <dd className="font-mono font-semibold text-paper">{num(active.suppressed_count)}</dd>
              </div>
            </dl>
            {brokenToolCount(active) > 0 && (
              <p className="mt-1.5 text-[11px] font-semibold text-caution-ink">
                {brokenToolCount(active)} {brokenToolCount(active) === 1 ? "tool" : "tools"} did not run
              </p>
            )}
            <p className="mt-1.5 text-[11px] text-mute">Click to open scan detail.</p>
          </div>
        )}

        <svg
          ref={svgRef}
          viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
          className="block h-auto w-full"
          role="group"
          aria-label={`Posture trend chart across ${points.length} complete scans from ${whenShort(first.started)} to ${whenShort(last.started)}. Open findings by severity and suppressed findings. Use the Data table view for exact values.`}
          onMouseLeave={onLeave}
        >
          <title>Open findings by severity and suppressed findings across complete scans</title>

          {currentIndex >= 0 && chart.bands[currentIndex] && (
            <rect
              x={chart.bands[currentIndex].x}
              y={4}
              width={chart.bands[currentIndex].width}
              height={VIEW_H - 8}
              rx={4}
              fill="var(--select)"
              opacity={activeIndex === currentIndex ? 0.55 : 0.32}
            />
          )}
          {activeIndex !== null && activeIndex !== currentIndex && chart.bands[activeIndex] && (
            <rect
              x={chart.bands[activeIndex].x}
              y={4}
              width={chart.bands[activeIndex].width}
              height={VIEW_H - 8}
              rx={4}
              fill="var(--select)"
              opacity={0.55}
            />
          )}

          <text x={LEFT} y={PLOT_TOP - 9} style={{ fill: "var(--mute)", fontSize: 9, fontWeight: 700, letterSpacing: "0.08em" }}>
            OPEN FINDINGS
          </text>

          {chart.ticks.map((tick) => (
            <g key={tick.value}>
              <line
                x1={LEFT}
                x2={LEFT + PLOT_W}
                y1={tick.y}
                y2={tick.y}
                style={{ stroke: tick.value === 0 ? "var(--line-strong)" : "var(--line)" }}
                strokeWidth={tick.value === 0 ? 1.2 : 1}
                strokeDasharray={tick.value === 0 ? undefined : "2 4"}
              />
              <text
                x={LEFT - 8}
                y={tick.y}
                dy="0.35em"
                textAnchor="end"
                style={{ fill: "var(--mute)", fontFamily: "var(--font-mono)", fontSize: 10.5 }}
                className="tabular-nums"
              >
                {tick.value}
              </text>
            </g>
          ))}
          <line x1={LEFT} x2={LEFT} y1={PLOT_TOP} y2={PLOT_BOTTOM} style={{ stroke: "var(--line-strong)" }} strokeWidth={1} />

          {chart.labelIndices.map((i) => (
            <g key={`x-${points[i].id}`}>
              <line x1={chart.xs[i]} x2={chart.xs[i]} y1={PLOT_BOTTOM} y2={PLOT_BOTTOM + 4} style={{ stroke: "var(--line-strong)" }} strokeWidth={1} />
              <text
                x={chart.xs[i]}
                y={DATE_Y}
                textAnchor={i === 0 ? "start" : i === points.length - 1 ? "end" : "middle"}
                style={{ fill: "var(--mute)", fontFamily: "var(--font-mono)", fontSize: 10.5 }}
                className="tabular-nums"
              >
                {whenShort(points[i].started)}
              </text>
            </g>
          ))}

          {SEVERITIES.map((s, si) => {
            const pts = chart.series[si]
            const allZero = pts.every((p) => p.value === 0)
            return (
              <g key={s}>
                {!allZero && (
                  <path
                    d={linePath(pts)}
                    fill="none"
                    style={{ stroke: SEV_LINE[s] }}
                    strokeWidth={2.2}
                    strokeLinejoin="round"
                    strokeLinecap="round"
                  />
                )}
                {pts.map((p, i) =>
                  p.value > 0 || activeIndex === i ? (
                    <circle
                      key={`${points[i].id}-${s}`}
                      cx={p.x}
                      cy={p.y}
                      r={activeIndex === i ? 4 : 2.7}
                      style={{ stroke: SEV_LINE[s], fill: activeIndex === i ? SEV_LINE[s] : "var(--well)" }}
                      strokeWidth={1.6}
                    />
                  ) : null,
                )}
              </g>
            )
          })}

          <path
            d={linePath(chart.suppressed)}
            fill="none"
            style={{ stroke: "var(--paper)", opacity: 0.72 }}
            strokeWidth={1.9}
            strokeDasharray="7 5"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
          {chart.suppressed.map((p, i) =>
            p.value > 0 || activeIndex === i ? (
              <circle
                key={`sup-${points[i].id}`}
                cx={p.x}
                cy={p.y}
                r={activeIndex === i ? 3.8 : 2.5}
                style={{ stroke: "var(--paper)", fill: "var(--well)", opacity: 0.85 }}
                strokeWidth={1.6}
              />
            ) : null,
          )}

          {activeIndex !== null && chart.xs[activeIndex] !== undefined && (
            <line
              x1={chart.xs[activeIndex]}
              x2={chart.xs[activeIndex]}
              y1={PLOT_TOP}
              y2={TIMELINE_Y + 16}
              style={{ stroke: "var(--primary)" }}
              strokeWidth={1}
              strokeDasharray="3 3"
              opacity={0.8}
            />
          )}

          <line x1={LEFT} x2={LEFT + PLOT_W} y1={TIMELINE_TOP} y2={TIMELINE_TOP} style={{ stroke: "var(--line)" }} strokeWidth={1} />
          <line x1={LEFT} x2={LEFT + PLOT_W} y1={TIMELINE_Y} y2={TIMELINE_Y} style={{ stroke: "var(--line-strong)" }} strokeWidth={1.2} />
          <text
            x={LEFT - 8}
            y={TIMELINE_Y}
            dy="0.35em"
            textAnchor="end"
            style={{ fill: "var(--mute)", fontSize: 8.5, fontWeight: 700, letterSpacing: "0.08em" }}
          >
            VERDICT
          </text>

          {points.map((p, i) => {
            const meta = metaOf(p.verdict)
            const current = p.id === scanId
            return (
              <g key={`marker-${p.id}`} aria-hidden="true">
                {current && <circle cx={chart.xs[i]} cy={TIMELINE_Y} r={14} fill="none" style={{ stroke: "var(--primary)" }} strokeWidth={2} />}
                <circle cx={chart.xs[i]} cy={TIMELINE_Y} r={activeIndex === i ? 10.5 : 9.5} style={{ fill: meta.fill, stroke: "var(--panel)" }} strokeWidth={2} />
                <text
                  x={chart.xs[i]}
                  y={TIMELINE_Y}
                  dy="0.35em"
                  textAnchor="middle"
                  style={{ fill: meta.ink, fontFamily: "var(--font-sans)", fontSize: 10.5, fontWeight: 800 }}
                >
                  {meta.symbol}
                </text>
              </g>
            )
          })}

          {points.map((p, i) => {
            const band = chart.bands[i]
            const meta = metaOf(p.verdict)
            const current = p.id === scanId
            const label = `Run #${p.id}, ${whenFull(p.started)}, ${meta.word}, ${openTotal(p)} open findings, ${num(p.suppressed_count)} suppressed. Activate to open scan ${p.id}.`
            return (
              <rect
                key={`hit-${p.id}`}
                x={band.x}
                y={4}
                width={band.width}
                height={TIMELINE_BOTTOM - 4}
                fill="transparent"
                pointerEvents="all"
                tabIndex={0}
                role="link"
                aria-label={label}
                aria-current={current ? "page" : undefined}
                aria-describedby={activeIndex === i ? "trend-tooltip" : undefined}
                className="cursor-pointer"
                onMouseEnter={() => setActiveIndex(i)}
                onFocus={() => setActiveIndex(i)}
                onBlur={() => setActiveIndex((cur) => (cur === i ? null : cur))}
                onClick={() => openScan(p.id)}
                onKeyDown={(e) => {
                  if (e.key === "Enter" || e.key === " ") {
                    e.preventDefault()
                    openScan(p.id)
                  }
                }}
              />
            )
          })}
        </svg>
      </div>
    </div>
  )
}

function TrendTable({ points, scanId }: { points: TrendPoint[]; scanId: number }) {
  return (
    <div className="overflow-x-auto rounded-lg border border-line">
      <table className="ruled min-w-[780px]">
        <caption className="sr-only">
          Complete scans with post-suppression open findings by severity, suppressed count, and release-gate verdict.
        </caption>
        <thead>
          <tr>
            <th scope="col">Run</th>
            <th scope="col">Started</th>
            <th scope="col">Verdict</th>
            {SEVERITIES.map((s) => (
              <th key={s} scope="col" className="text-right">
                {s}
              </th>
            ))}
            <th scope="col" className="text-right">
              Open
            </th>
            <th scope="col" className="text-right">
              Suppressed
            </th>
          </tr>
        </thead>
        <tbody>
          {points.map((p) => {
            const current = p.id === scanId
            const meta = metaOf(p.verdict)
            return (
              <tr key={p.id} aria-selected={current} className={cn("transition-colors hover:bg-surface/55", current && "bg-select/60")}>
                <td className="whitespace-nowrap">
                  <Link
                    to={`/scans/${p.id}`}
                    aria-current={current ? "page" : undefined}
                    className="font-mono text-label font-bold text-primary-ink hover:underline"
                  >
                    #{p.id}
                  </Link>
                  {current && <span className="ml-1.5 text-[10px] font-bold uppercase tracking-[0.05em] text-primary-ink">Current</span>}
                </td>
                <td className="whitespace-nowrap text-label text-mute">{whenFull(p.started)}</td>
                <td className="whitespace-nowrap">
                  <Tag tone={meta.tone}>
                    {meta.symbol} {meta.word}
                  </Tag>
                </td>
                {SEVERITIES.map((s) => (
                  <td key={s} className={cn("text-right font-mono tabular-nums", severityCount(p, s) > 0 ? "font-bold text-paper" : "text-mute")}>
                    {severityCount(p, s)}
                  </td>
                ))}
                <td className="text-right font-mono font-bold text-paper tabular-nums">{openTotal(p)}</td>
                <td className="text-right font-mono text-mute tabular-nums">{num(p.suppressed_count)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function TrendView({
  scanId,
  projectId,
  targetUrl,
  sourcePath,
}: {
  scanId: number
  projectId?: number | null
  targetUrl: string
  sourcePath: string
}) {
  const [points, setPoints] = useState<TrendPoint[] | null>(null)
  const [error, setError] = useState("")
  const [reloads, setReloads] = useState(0)
  const [mode, setMode] = useState<"chart" | "table">("chart")

  useEffect(() => {
    let dead = false
    setPoints(null)
    setError("")
    const qs = new URLSearchParams({ limit: "30" })
    if (projectId !== null && projectId !== undefined) qs.set("project_id", String(projectId))
    else {
      qs.set("target_url", targetUrl)
      qs.set("source_path", sourcePath)
    }
    api<TrendResponse>(`/api/history/trends?${qs.toString()}`).then(
      (res) => {
        if (!dead) setPoints(pointsFrom(res))
      },
      (e: Error) => {
        if (!dead) setError(e.message || "The local API did not answer.")
      },
    )
    return () => {
      dead = true
    }
  }, [projectId, targetUrl, sourcePath, reloads])

  const retry = () => setReloads((n) => n + 1)

  if (error) {
    return (
      <div className="mx-auto w-full max-w-[1680px] p-4 sm:p-6">
        <Empty title="Trends could not be loaded" kind="problem">
          {error}{" "}
          <button type="button" onClick={retry} className="cursor-pointer font-semibold text-primary-ink underline">
            Try again
          </button>
        </Empty>
      </div>
    )
  }

  if (!points) {
    return (
      <div className="mx-auto w-full max-w-[1680px] p-4 sm:p-6">
        <Empty title="Loading posture trends" kind="busy">
          Reading completed scans…
        </Empty>
      </div>
    )
  }

  if (points.length < 2) {
    return (
      <div className="mx-auto w-full max-w-[1680px] p-4 sm:p-6">
        <Empty title="Not enough complete scans for trends">
          Run at least two complete scans of this target or project to see posture trends.
        </Empty>
      </div>
    )
  }

  const first = points[0]
  const latest = points[points.length - 1]
  const latestMeta = metaOf(latest.verdict)
  const includesCurrent = points.some((p) => p.id === scanId)

  return (
    <div className="mx-auto w-full max-w-[1680px] p-4 sm:p-6">
      <section className="sheet min-w-0 overflow-hidden" aria-labelledby="trend-view-title">
        <header className="flex flex-wrap items-start justify-between gap-3 border-b border-line px-4 py-3.5 sm:px-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h2 id="trend-view-title" className="text-title font-bold tracking-[-0.015em] text-paper">
                Posture trends
              </h2>
              <Tag tone={latestMeta.tone}>
                Latest: {latestMeta.symbol} {latestMeta.upper}
              </Tag>
              {includesCurrent && latest.id !== scanId && <Tag tone="accent">Current scan #{scanId}</Tag>}
            </div>
            <p className="mt-1 max-w-[72ch] text-label text-mute">
              Open findings after active suppressions across complete scans. Click any point or verdict marker to open that run.
            </p>
          </div>
          <div role="group" aria-label="Trend display mode" className="inline-flex shrink-0 rounded-md border border-line-strong bg-surface/60 p-0.5">
            {(["chart", "table"] as const).map((m) => (
              <button
                key={m}
                type="button"
                aria-pressed={mode === m}
                onClick={() => setMode(m)}
                className={cn(
                  "cursor-pointer rounded-sm px-2.5 py-1 text-label font-semibold transition-colors",
                  mode === m ? "bg-select text-primary-ink shadow-xs" : "text-mute hover:text-paper",
                )}
              >
                {m === "chart" ? "Chart" : "Data table"}
              </button>
            ))}
          </div>
        </header>

        <div className="grid gap-4 px-4 py-4 sm:px-5">
          <TrendLegend points={points} />
          {mode === "chart" ? <TrendChart points={points} scanId={scanId} /> : <TrendTable points={points} scanId={scanId} />}
          <p className="text-[11px] text-mute">
            Showing {points.length} complete {points.length === 1 ? "scan" : "scans"} from{" "}
            <span className="font-mono text-paper">#{first.id}</span> to <span className="font-mono text-paper">#{latest.id}</span>. Counts
            exclude active suppressions; incomplete coverage is never shown as ready.
          </p>
        </div>
      </section>
    </div>
  )
}
