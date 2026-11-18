// Vulnerability databases and templates (backend/databases.py): types and wording. Pure, so `npm --prefix ui test` runs it;
// the API calls are in databasesApi.ts.

export interface DbRow {
  tool: string
  title: string
  updated: number | null // unix seconds the database was built; null = unknown
  age_days: number | null
  warn_days: number | null
  stale: boolean | null // null = no date, so no claim either way
}

export interface RefreshItem {
  tool: string
  state: "waiting" | "running" | "done" | "failed"
  output: string
}

export interface RefreshState {
  state: "idle" | "running" | "done" | "failed"
  tool?: string
  queue?: RefreshItem[]
}

/** Result of "Check for updates" (backend/latest.py). outdated null = cannot tell. */
export interface LatestRow {
  name: string
  installed: string
  latest: string | null
  outdated: boolean | null
  pinned?: string | null // downloaded tools only: the version this app ships and can install
  pinned_newer?: boolean // ...and it is newer than the installed one
}

/** "built today", "built 3 days ago", or "build date unknown". */
export function ageLabel(r: Pick<DbRow, "age_days">): string {
  if (r.age_days === null) return "Build date unknown"
  const d = Math.floor(r.age_days)
  return d < 1 ? "Built today" : d === 1 ? "Built 1 day ago" : `Built ${d} days ago`
}

/** One sentence for the New scan screen, or "" when nothing is stale. */
export function staleWarning(rows: DbRow[]): string {
  const stale = rows.filter((r) => r.stale)
  if (!stale.length) return ""
  const what = stale.map((r) => `${r.title} (${Math.floor(r.age_days ?? 0)} days old)`).join(", ")
  return `${what}: an old database can miss recent vulnerabilities.`
}
