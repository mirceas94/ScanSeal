import type { InstallState } from "@/lib/install"
import { installProgress } from "@/lib/installProgress"

export function InstallProgress({ state, titles }: { state: InstallState; titles: (tool: string) => string }) {
  const p = installProgress(state)
  const running = state.state === "running"
  const label = running
    ? `${p.finished} of ${p.total} finished${p.current ? `, now ${titles(p.current)}` : ""}`
    : `${p.finished - p.failed} of ${p.total} installed${p.failed ? `, ${p.failed} did not finish` : ""}`
  return (
    <div className="sheet grid gap-2 p-4">
      <div
        role="progressbar"
        aria-label="Install progress"
        aria-valuemin={0}
        aria-valuemax={p.total}
        aria-valuenow={p.finished}
        aria-valuetext={label}
        className="relative h-2 overflow-hidden rounded-full bg-surface"
      >
        <div
          className={`h-full rounded-full ${p.failed && !running ? "bg-danger-ink" : running ? "bg-primary" : "bg-safe-ink"} ${p.indeterminate ? "bar-indeterminate absolute inset-y-0 left-0 w-1/3" : "transition-[width] duration-300 motion-reduce:transition-none"}`}
          style={p.indeterminate ? undefined : { width: `${p.percent}%` }}
        />
      </div>
      <p className="text-label tabular-nums text-mute" aria-live="polite">
        {label}
      </p>
    </div>
  )
}
