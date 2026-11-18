import type { InstallState } from "./install.ts"

export interface InstallProgress {
  total: number
  finished: number // done or failed
  failed: number
  current: string // the tool being worked on, "" when none
  /** 0 to 100 by tools finished. winget gives no percentage of its own, so the first tool is "indeterminate" until it ends. */
  percent: number
  indeterminate: boolean
}

/** How far a batch (or a single install) is. */
export function installProgress(s: InstallState): InstallProgress {
  const q = s.queue
  if (!q) {
    const ended = s.state === "done" || s.state === "failed"
    return { total: 1, finished: ended ? 1 : 0, failed: s.state === "failed" ? 1 : 0, current: s.state === "running" ? (s.tool ?? "") : "", percent: ended ? 100 : 0, indeterminate: s.state === "running" }
  }
  const finished = q.filter((x) => x.state === "done" || x.state === "failed").length
  return {
    total: q.length,
    finished,
    failed: q.filter((x) => x.state === "failed").length,
    current: q.find((x) => x.state === "running")?.tool ?? "",
    percent: q.length ? Math.round((finished / q.length) * 100) : 0,
    indeterminate: s.state === "running" && finished === 0,
  }
}
