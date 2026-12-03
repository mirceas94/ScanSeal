import { Check, ChevronDown, List } from "lucide-react"
import { useEffect, useMemo, useRef, useState } from "react"
import { Link } from "react-router-dom"
import { Tag } from "@/components/Tag"
import { groupScansForSwitcher, labelOf, type ScanRow } from "@/lib/history"
import type { StoredScan } from "@/lib/results"
import { cn } from "@/lib/utils"

const whenShort = (s: number) =>
  new Date(s * 1000).toLocaleString([], {
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  })

function SwitcherItem({
  row,
  active,
  showTarget,
  onPick,
}: {
  row: ScanRow
  active: boolean
  showTarget: boolean
  onPick: (row: ScanRow) => void
}) {
  const tone = row.status === "complete" ? "safe" : row.status === "failed" ? "warn" : "caution"
  return (
    <button
      type="button"
      role="option"
      aria-selected={active}
      onClick={() => onPick(row)}
      className={cn(
        "flex w-full cursor-pointer items-start gap-2.5 rounded-md px-2.5 py-2 text-left transition-colors",
        active ? "bg-select text-paper" : "hover:bg-surface/80",
      )}
    >
      <span className="mt-0.5 w-8 shrink-0 font-mono text-[11.5px] font-bold text-primary-ink tabular-nums">#{row.id}</span>
      <span className="min-w-0 flex-1">
        {showTarget && (
          <span className="block truncate text-label font-semibold text-paper" title={labelOf(row)}>
            {labelOf(row)}
          </span>
        )}
        <span className={cn("flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11.5px]", showTarget ? "text-mute" : "text-paper")}>
          <span className="capitalize font-medium">{row.profile === "imported" ? "SARIF" : row.profile}</span>
          <span className="text-mute">·</span>
          <span className="text-mute tabular-nums">{whenShort(row.started)}</span>
          <span className="text-mute">·</span>
          <span className="font-mono text-mute tabular-nums">
            {row.status === "running" ? "running" : `${row.total} ${row.total === 1 ? "finding" : "findings"}`}
          </span>
        </span>
      </span>
      <span className="flex shrink-0 items-center gap-1.5">
        {row.status !== "complete" && <Tag tone={tone}>{row.status}</Tag>}
        {active && <Check className="size-3.5 text-primary-ink" aria-hidden="true" />}
      </span>
    </button>
  )
}

export function ScanSwitcher({
  scan,
  rows,
  onSelect,
}: {
  scan: StoredScan
  rows: ScanRow[]
  onSelect: (row: ScanRow) => void
}) {
  const [open, setOpen] = useState(false)
  const wrapRef = useRef<HTMLDivElement>(null)
  const targetLabel = scan.target_url || scan.source_path || `Scan #${scan.id}`

  const { sameTarget, other } = useMemo(
    () => groupScansForSwitcher(rows, { id: scan.id, target_url: scan.target_url, source_path: scan.source_path }),
    [rows, scan.id, scan.target_url, scan.source_path],
  )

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

  const canSwitch = rows.length > 1

  if (!canSwitch) {
    return (
      <span className="inline-flex min-w-0 items-baseline gap-1.5 text-[18px] font-bold tracking-[-0.02em] text-paper">
        <span className="font-mono text-mute">#{scan.id}</span>
        <span className="truncate">{targetLabel}</span>
      </span>
    )
  }

  return (
    <div ref={wrapRef} className="relative min-w-0 max-w-full">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        title="Switch to another scan"
        className={cn(
          "group inline-flex max-w-full cursor-pointer items-center gap-2 rounded-md border px-2.5 py-1 text-left transition-colors",
          open
            ? "border-primary bg-select text-paper"
            : "border-transparent hover:border-line-strong hover:bg-surface/80",
        )}
      >
        <span className="shrink-0 font-mono text-[17px] font-bold text-primary-ink tabular-nums">#{scan.id}</span>
        <span className="truncate text-[17px] font-bold tracking-[-0.02em] text-paper">{targetLabel}</span>
        <ChevronDown
          className={cn("size-4 shrink-0 text-mute transition-transform group-hover:text-paper", open && "rotate-180 text-primary-ink")}
          aria-hidden="true"
        />
      </button>

      {open && (
        <div
          role="listbox"
          aria-label="Switch scan"
          className="absolute left-0 top-full z-40 mt-1.5 flex max-h-[min(28rem,70vh)] w-[min(26rem,92vw)] flex-col overflow-hidden rounded-lg border border-line-strong bg-panel shadow-[0_18px_44px_rgba(3,7,18,0.62)]"
        >
          <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
            {sameTarget.length > 0 && (
              <div>
                <div className="caps px-2.5 py-1.5 text-[10px] text-mute">
                  This target · {sameTarget.length} {sameTarget.length === 1 ? "run" : "runs"}
                </div>
                <div className="grid gap-0.5">
                  {sameTarget.map((r) => (
                    <SwitcherItem
                      key={r.id}
                      row={r}
                      active={r.id === scan.id}
                      showTarget={false}
                      onPick={(picked) => {
                        setOpen(false)
                        onSelect(picked)
                      }}
                    />
                  ))}
                </div>
              </div>
            )}

            {other.length > 0 && (
              <div className={cn(sameTarget.length > 0 && "mt-1.5 border-t border-line pt-1.5")}>
                <div className="caps px-2.5 py-1.5 text-[10px] text-mute">Other recent scans</div>
                <div className="grid gap-0.5">
                  {other.slice(0, 12).map((r) => (
                    <SwitcherItem
                      key={r.id}
                      row={r}
                      active={r.id === scan.id}
                      showTarget
                      onPick={(picked) => {
                        setOpen(false)
                        onSelect(picked)
                      }}
                    />
                  ))}
                </div>
              </div>
            )}
          </div>

          <div className="border-t border-line bg-well/60 px-3 py-2">
            <Link
              to="/scans"
              onClick={() => setOpen(false)}
              className="inline-flex items-center gap-1.5 text-label font-semibold text-primary-ink hover:underline"
            >
              <List className="size-3.5" aria-hidden="true" />
              Browse all {rows.length} scans →
            </Link>
          </div>
        </div>
      )}
    </div>
  )
}
