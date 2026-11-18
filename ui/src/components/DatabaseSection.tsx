import { RefreshCw } from "lucide-react"
import { useCallback, useEffect, useState } from "react"
import { Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { type DbRow, type RefreshState, ageLabel } from "@/lib/databases"
import { getDatabases, getRefresh, startRefresh } from "@/lib/databasesApi"

/** Age of each scanner database, with a Refresh button. Renders nothing when no tool with a database is installed. */
export function DatabaseSection() {
  const [rows, setRows] = useState<DbRow[] | null>(null)
  const [job, setJob] = useState<RefreshState>({ state: "idle" })
  const [error, setError] = useState("")
  const load = useCallback(() => getDatabases().then(setRows, () => setRows([])), [])

  useEffect(() => {
    void load()
    getRefresh().then((s) => s.state === "running" && setJob(s), () => undefined) // one started before this screen was opened
  }, [load])

  useEffect(() => {
    if (job.state !== "running") return
    const id = window.setInterval(() => {
      getRefresh().then(
        (s) => {
          setJob(s)
          if (s.state !== "running") void load()
        },
        () => undefined,
      )
    }, 2000)
    return () => window.clearInterval(id)
  }, [job.state, load])

  if (!rows || rows.length === 0) return null
  const running = job.state === "running"
  const go = async (tools: string[]) => {
    setError("")
    try {
      setJob(await startRefresh(tools))
    } catch (e) {
      setError((e as Error).message)
    }
  }
  const state = (tool: string) => job.queue?.find((q) => q.tool === tool)
  return (
    <section aria-label="Databases" className="grid gap-2">
      <div className="flex flex-wrap items-baseline gap-x-3">
        <h2 className="caps">Databases and templates</h2>
        {rows.length > 1 && (
          <Button variant="secondary" size="sm" disabled={running} onClick={() => go(rows.map((r) => r.tool))}>
            <RefreshCw aria-hidden="true" />
            Refresh all
          </Button>
        )}
      </div>
      <p className="max-w-[65ch] text-label text-mute">
        Trivy and Grype update their database on each online scan; an old one only matters offline. Refreshing downloads from the internet and cannot run during a scan.
      </p>
      <ul className="sheet" aria-live="polite">
        {rows.map((r) => {
          const q = state(r.tool)
          return (
            <li key={r.tool} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <span className="font-bold">{r.title}</span>
                <span className="text-label text-mute">{r.updated === null && r.warn_days === null ? "Templates: refresh on request" : ageLabel(r)}</span>
                {r.stale === true && <Tag tone="warn">Out of date</Tag>}
                {r.stale === false && <Tag tone="safe">Up to date</Tag>}
                {q?.state === "running" && <Tag tone="caution">Refreshing</Tag>}
                {q?.state === "done" && <Tag tone="safe">Refreshed</Tag>}
                {q?.state === "failed" && <Tag tone="warn">Failed</Tag>}
                <Button variant="secondary" size="sm" className="ml-auto" disabled={running} onClick={() => go([r.tool])}>
                  <RefreshCw aria-hidden="true" />
                  Refresh
                </Button>
              </div>
              {q?.state === "running" && <p className="text-label text-mute">Downloading. The first time can take several minutes; you can leave this screen.</p>}
              {q?.state === "failed" && q.output && <pre className="whitespace-pre-wrap text-label text-mute [overflow-wrap:anywhere]">{q.output}</pre>}
            </li>
          )
        })}
      </ul>
      {error && (
        <p role="alert" className="text-label font-bold text-paper">
          {error}
        </p>
      )}
    </section>
  )
}
