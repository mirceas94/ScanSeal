import type { InstallState } from "@/lib/install"
import { installProgress } from "@/lib/installProgress"

/** Progress of an install batch: tools finished out of the total, and which one runs now. winget reports no percentage,
 * so the bar moves when a tool ends; while the first one runs it is a pulsing stripe instead of a made-up number. */
export function InstallProgress({ state, titles }: { state: InstallState; titles: (tool: string) => string }) {
  const p = installProgress(state)
  const running = state.state === "running"
  const label = running
    ? `${p.finished} of ${p.total} finished${p.current ? `, now ${titles(p.current)}` : ""}`
    : `${p.finished - p.failed} of ${p.total} installed${p.failed ? `, ${p.failed} did not finish` : ""}`
  return (
    <div className="grid gap-1">
      <div
        role="progressbar"
        aria-label="Install progress"
        aria-valuemin={0}
        aria-valuemax={p.total}
        aria-valuenow={p.finished}
        aria-valuetext={label}
        className="h-2 overflow-hidden rounded-sm border border-line bg-panel"
      >
        <div
          className={`h-full ${p.failed && !running ? "bg-paper" : "bg-safe"} ${p.indeterminate ? "w-1/4 motion-safe:animate-pulse" : "transition-[width] duration-300 motion-reduce:transition-none"}`}
          style={p.indeterminate ? undefined : { width: `${p.percent}%` }}
        />
      </div>
      <p className="text-label tabular-nums text-mute" aria-live="polite">
        {label}
      </p>
    </div>
  )
}
