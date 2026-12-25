import { RefreshCw, Search, ShieldOff } from "lucide-react"
import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { SEVERITIES, type Severity } from "@/lib/live"
import { SUPPRESS_WORD } from "@/lib/results"
import { SEV_SOFT } from "@/lib/severity"
import { cn } from "@/lib/utils"
import { Empty } from "@/pages/Placeholder"

export interface SuppressionRow {
  target_url: string
  source_path: string
  finding_id: string
  fingerprint?: string | null
  status: "false_positive" | "accepted"
  reason: string
  created: number
  expires: number | null
  days_remaining: number | null
  expired: boolean
  title?: string | null
  severity?: string | null
  label: string
}

type ExpiryFilter = "active" | "expiring" | "expired" | "all"
type StatusFilter = "all" | "false_positive" | "accepted"
type SuppressionsResponse =
  | SuppressionRow[]
  | { items?: SuppressionRow[]; suppressions?: SuppressionRow[]; rows?: SuppressionRow[] }

const TABS: { id: ExpiryFilter; label: string }[] = [
  { id: "active", label: "Active" },
  { id: "expiring", label: "Expiring (<14d)" },
  { id: "expired", label: "Expired" },
  { id: "all", label: "All" },
]

const SELECT =
  "h-9 min-w-0 rounded-md border border-line-strong bg-surface px-2.5 text-label font-medium text-paper transition-colors hover:border-field focus:border-primary"
const CHECKBOX = "size-4 shrink-0 cursor-pointer accent-[var(--primary)] disabled:cursor-not-allowed disabled:opacity-50"

const keyOf = (r: SuppressionRow): string => JSON.stringify([r.target_url, r.source_path, r.finding_id])
const isExpiring = (r: SuppressionRow): boolean => !r.expired && r.days_remaining !== null && r.days_remaining < 14
const matchesExpiry = (r: SuppressionRow, filter: ExpiryFilter): boolean => {
  if (filter === "all") return true
  if (filter === "expired") return r.expired
  if (filter === "active") return !r.expired
  return isExpiring(r)
}

const formatDate = (unix: number): string => {
  const d = new Date(unix * 1000)
  return Number.isNaN(d.getTime()) ? "an unknown date" : d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" })
}

function expiryBadge(daysRemaining: number): string {
  const days = Math.max(0, Math.floor(daysRemaining))
  if (days === 0) return "Expiring today"
  return days === 1 ? "1 day left" : `${days} days left`
}

function rowsFrom(res: SuppressionsResponse): SuppressionRow[] {
  if (Array.isArray(res)) return res
  return res.items ?? res.suppressions ?? res.rows ?? []
}

function sevOf(value: string | null | undefined): Severity | null {
  return value && (SEVERITIES as string[]).includes(value) ? (value as Severity) : null
}

function titleOf(r: SuppressionRow): string {
  const title = r.title?.trim()
  return title || `Finding ${r.finding_id}`
}

function labelOf(r: SuppressionRow): string {
  return r.label?.trim() || r.target_url || r.source_path || "(no target)"
}

function useSuppressionRows() {
  const [rows, setRows] = useState<SuppressionRow[] | null>(null)
  const [error, setError] = useState("")
  const [loading, setLoading] = useState(false)
  const [n, setN] = useState(0)

  useEffect(() => {
    let dead = false
    setLoading(true)
    setError("")
    api<SuppressionsResponse>("/api/suppressions?include_expired=true")
      .then(
        (res) => {
          if (!dead) setRows(rowsFrom(res))
        },
        (e: Error) => {
          if (!dead) setError(e.message || "The local API did not answer.")
        },
      )
      .finally(() => {
        if (!dead) setLoading(false)
      })
    return () => {
      dead = true
    }
  }, [n])

  const reload = useCallback(() => setN((x) => x + 1), [])
  const remove = useCallback((items: SuppressionRow[]) => {
    const keys = new Set(items.map(keyOf))
    setRows((prev) => (prev ? prev.filter((r) => !keys.has(keyOf(r))) : prev))
  }, [])

  return { rows, error, loading, reload, remove }
}

export function SuppressionsView() {
  const { rows, error, loading, reload, remove } = useSuppressionRows()
  const [expiry, setExpiry] = useState<ExpiryFilter>("active")
  const [status, setStatus] = useState<StatusFilter>("all")
  const [query, setQuery] = useState("")
  const [selected, setSelected] = useState<Set<string>>(() => new Set())
  const [revoking, setRevoking] = useState<string | null>(null)
  const [actionError, setActionError] = useState("")
  const [notice, setNotice] = useState("")

  const selectAllRef = useRef<HTMLInputElement>(null)
  const lastIndexRef = useRef<number | null>(null)
  const shiftRef = useRef(false)

  useEffect(() => {
    lastIndexRef.current = null
  }, [expiry, status, query])

  const counts = useMemo(() => {
    const c: Record<ExpiryFilter, number> = { active: 0, expiring: 0, expired: 0, all: rows?.length ?? 0 }
    for (const r of rows ?? []) {
      if (r.expired) c.expired++
      else {
        c.active++
        if (isExpiring(r)) c.expiring++
      }
    }
    return c
  }, [rows])

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    return (rows ?? []).filter((r) => {
      if (!matchesExpiry(r, expiry)) return false
      if (status !== "all" && r.status !== status) return false
      if (!q) return true
      const haystack = [r.title, r.reason, r.finding_id, r.target_url, r.source_path, r.fingerprint, r.label]
        .filter(Boolean)
        .join("\n")
        .toLowerCase()
      return haystack.includes(q)
    })
  }, [rows, expiry, status, query])

  const selectedRows = useMemo(() => (rows ?? []).filter((r) => selected.has(keyOf(r))), [rows, selected])
  const selectedCount = selectedRows.length
  const allVisibleSelected = visible.length > 0 && visible.every((r) => selected.has(keyOf(r)))
  const someVisibleSelected = visible.some((r) => selected.has(keyOf(r))) && !allVisibleSelected

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someVisibleSelected
  }, [someVisibleSelected])

  const clearSelection = useCallback(() => {
    setSelected(new Set())
    lastIndexRef.current = null
  }, [])

  const toggleRow = (index: number, nextChecked: boolean, range: boolean) => {
    const anchor = lastIndexRef.current
    setSelected((prev) => {
      const next = new Set(prev)
      if (range && anchor !== null && anchor >= 0 && anchor < visible.length) {
        const [a, b] = anchor < index ? [anchor, index] : [index, anchor]
        for (let i = a; i <= b; i++) {
          const key = keyOf(visible[i])
          if (nextChecked) next.add(key)
          else next.delete(key)
        }
      } else {
        const key = keyOf(visible[index])
        if (nextChecked) next.add(key)
        else next.delete(key)
      }
      return next
    })
    lastIndexRef.current = index
  }

  const toggleAllVisible = (checked: boolean) => {
    setSelected((prev) => {
      const next = new Set(prev)
      for (const r of visible) {
        const key = keyOf(r)
        if (checked) next.add(key)
        else next.delete(key)
      }
      return next
    })
    lastIndexRef.current = null
  }

  async function revoke(items: SuppressionRow[], actionKey: string) {
    if (!items.length || revoking !== null) return
    setRevoking(actionKey)
    setActionError("")
    setNotice("")
    try {
      await api("/api/suppressions/revoke", {
        method: "POST",
        body: JSON.stringify({
          items: items.map((r) => ({ target_url: r.target_url, source_path: r.source_path, finding_id: r.finding_id })),
        }),
      })
      const keys = new Set(items.map(keyOf))
      setSelected((prev) => {
        const next = new Set(prev)
        for (const key of keys) next.delete(key)
        return next
      })
      lastIndexRef.current = null
      remove(items)
      setNotice(`Revoked ${items.length} ${items.length === 1 ? "suppression" : "suppressions"}.`)
      reload()
    } catch (e) {
      setActionError(e instanceof Error && e.message ? e.message : "The local API did not answer.")
    } finally {
      setRevoking(null)
    }
  }

  const clearFilters = () => {
    setExpiry("active")
    setStatus("all")
    setQuery("")
  }

  if (!rows && error) {
    return (
      <Empty title="Suppressions could not be loaded" kind="problem">
        {error}{" "}
        <button type="button" onClick={reload} className="cursor-pointer font-semibold text-primary-ink underline">
          Try again
        </button>
      </Empty>
    )
  }

  if (!rows) {
    return (
      <Empty title="Loading suppressions" kind="busy">
        Reading saved suppressions…
      </Empty>
    )
  }

  if (rows.length === 0) {
    return (
      <Empty title="No suppressions yet">
        False-positive and accepted-risk suppressions recorded from findings will appear here, with their reasons and expiry dates.
      </Empty>
    )
  }

  const hasFilters = expiry !== "active" || status !== "all" || query.trim() !== ""
  const bulkBusy = revoking === "bulk"
  const revokeDisabled = revoking !== null

  return (
    <section aria-labelledby="suppressions-heading" className="grid gap-3">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div className="min-w-0">
          <h2 id="suppressions-heading" className="text-title font-bold tracking-[-0.015em] text-paper">
            Suppression manager
          </h2>
          <p className="mt-0.5 max-w-[74ch] text-label text-mute">
            Review active, expiring, and expired false-positive or accepted-risk decisions. Revoking a suppression restores its finding to
            counts, exports, and Compare.
          </p>
        </div>
        <Button variant="secondary" size="sm" type="button" onClick={reload} disabled={loading || revoking !== null}>
          <RefreshCw className={cn(loading && "animate-spin motion-reduce:animate-none")} aria-hidden="true" />
          {loading ? "Refreshing…" : "Refresh"}
        </Button>
      </div>

      {selectedCount > 0 && (
        <div className="sticky top-0 z-20 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-primary/40 bg-panel/95 px-3.5 py-2.5 shadow-lg backdrop-blur-sm">
          <p role="status" aria-live="polite" className="text-label font-semibold text-paper tabular-nums">
            {selectedCount} selected
            <span className="ml-2 font-normal text-mute">Shift+Click selects a range.</span>
          </p>
          <div className="flex flex-wrap items-center gap-1.5">
            <Button variant="ghost" size="sm" type="button" onClick={clearSelection} disabled={revokeDisabled}>
              Clear
            </Button>
            <Button variant="danger" size="sm" type="button" onClick={() => void revoke(selectedRows, "bulk")} disabled={revokeDisabled}>
              <ShieldOff aria-hidden="true" />
              {bulkBusy ? "Revoking…" : `Revoke selected (${selectedCount})`}
            </Button>
          </div>
        </div>
      )}

      {error && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-label font-medium text-danger-ink"
        >
          <span>Could not refresh suppressions: {error}</span>
          <button type="button" onClick={reload} disabled={loading} className="cursor-pointer font-semibold underline disabled:opacity-50">
            Try again
          </button>
        </div>
      )}

      {actionError && (
        <p role="alert" className="rounded-lg border border-danger/35 bg-danger/10 px-3.5 py-2.5 text-label font-medium text-danger-ink">
          Not revoked: {actionError}
        </p>
      )}

      {notice && (
        <p role="status" className="rounded-lg border border-safe/35 bg-safe/10 px-3.5 py-2.5 text-label font-medium text-safe-ink">
          {notice}
        </p>
      )}

      <div className="grid gap-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div role="group" aria-label="Filter suppressions by expiry" className="flex flex-wrap items-center gap-1.5">
            {TABS.map((tab) => {
              const on = expiry === tab.id
              return (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={on}
                  onClick={() => setExpiry(tab.id)}
                  className={cn(
                    "inline-flex cursor-pointer items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-label font-semibold transition-colors",
                    on
                      ? "border-primary bg-select text-paper"
                      : "border-line-strong bg-surface/60 text-mute hover:border-field hover:text-paper",
                  )}
                >
                  <span>{tab.label}</span>
                  <span className={cn("font-mono text-[11px] font-extrabold tabular-nums", on ? "text-primary-ink" : "text-mute")}>
                    {counts[tab.id]}
                  </span>
                </button>
              )
            })}
          </div>
          <div className="ml-auto flex flex-wrap items-center gap-2">
            <label htmlFor="suppression-status" className="caps">
              Status
            </label>
            <select
              id="suppression-status"
              value={status}
              onChange={(e) => setStatus(e.target.value as StatusFilter)}
              className={SELECT}
            >
              <option value="all">All</option>
              <option value="false_positive">False positive</option>
              <option value="accepted">Accepted risk</option>
            </select>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative min-w-[16rem] max-w-md flex-1">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-mute" aria-hidden="true" />
            <Input
              type="search"
              aria-label="Search suppressions"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search title, reason, finding ID, or target…"
              className="pl-8"
            />
          </div>
          <p className="text-label text-mute tabular-nums" aria-live="polite">
            Showing <strong className="text-paper">{visible.length}</strong> of {rows.length} {rows.length === 1 ? "suppression" : "suppressions"}
          </p>
          {hasFilters && (
            <button
              type="button"
              onClick={clearFilters}
              className="cursor-pointer text-label font-semibold text-primary-ink underline"
            >
              Clear filters
            </button>
          )}
          <span className="ml-auto hidden text-[11px] text-mute xl:inline">Shift+Click to select a range</span>
        </div>
      </div>

      {visible.length === 0 ? (
        <Empty title="No suppressions match these filters">
          Try another expiry or status filter, or{" "}
          <button type="button" onClick={clearFilters} className="cursor-pointer font-semibold text-primary-ink underline">
            clear the filters
          </button>{" "}
          and search again.
        </Empty>
      ) : (
        <div className="sheet overflow-x-auto">
          <table className="ruled min-w-[960px]">
            <caption className="sr-only">
              Saved suppressions with status, reason, target and source, expiry, and revoke actions.
            </caption>
            <thead>
              <tr>
                <th scope="col" className="w-10">
                  <input
                    ref={selectAllRef}
                    type="checkbox"
                    className={CHECKBOX}
                    checked={allVisibleSelected}
                    disabled={visible.length === 0 || revokeDisabled}
                    onChange={(e) => toggleAllVisible(e.target.checked)}
                    aria-label="Select all visible suppressions"
                  />
                </th>
                <th scope="col">Finding</th>
                <th scope="col">Decision</th>
                <th scope="col">Target &amp; source</th>
                <th scope="col">Expiry</th>
                <th scope="col" className="text-right">
                  Action
                </th>
              </tr>
            </thead>
            <tbody>
              {visible.map((r, index) => {
                const key = keyOf(r)
                const checked = selected.has(key)
                const sev = sevOf(r.severity)
                const title = titleOf(r)
                const label = labelOf(r)
                const hasTitle = Boolean(r.title?.trim())
                const expiring = isExpiring(r)
                const revokingThis = revoking === key
                const statusWord = SUPPRESS_WORD[r.status] ?? r.status
                const statusTone = r.status === "accepted" ? "caution" : "plain"
                const combinedLabel = r.target_url && r.source_path ? `${r.target_url} (${r.source_path})` : ""
                const showSource = Boolean(r.source_path) && r.source_path !== label && label !== combinedLabel
                return (
                  <tr key={key} aria-selected={checked} className="transition-colors hover:bg-surface/55">
                    <td>
                      <Checkbox
                        checked={checked}
                        disabled={revokeDisabled}
                        onClick={(e) => {
                          shiftRef.current = e.shiftKey
                        }}
                        onChange={(e) => {
                          toggleRow(index, e.target.checked, shiftRef.current)
                          shiftRef.current = false
                        }}
                        aria-label={`Select suppression for ${title} on ${label}`}
                      />
                    </td>
                    <td>
                      <div className="flex flex-wrap items-center gap-1.5">
                        {sev && (
                          <span
                            className={cn(
                              "inline-block shrink-0 rounded-sm px-1.5 py-0.5 text-[10px] font-extrabold uppercase leading-tight tracking-[0.06em]",
                              SEV_SOFT[sev],
                            )}
                          >
                            {sev}
                          </span>
                        )}
                        <span className="font-semibold text-paper [overflow-wrap:anywhere]">{title}</span>
                      </div>
                      {hasTitle && <p className="mt-1 font-mono text-[11px] text-mute [overflow-wrap:anywhere]">{r.finding_id}</p>}
                    </td>
                    <td>
                      <Tag tone={statusTone}>{statusWord}</Tag>
                      <p
                        className="mt-1.5 line-clamp-3 max-w-[38ch] whitespace-pre-wrap text-label text-mute [overflow-wrap:anywhere]"
                        title={r.reason || undefined}
                      >
                        {r.reason || "No reason recorded."}
                      </p>
                    </td>
                    <td>
                      <p className="max-w-[28ch] font-medium text-paper [overflow-wrap:anywhere]" title={r.target_url || r.source_path || undefined}>
                        {label}
                      </p>
                      {showSource && (
                        <p className="mt-0.5 max-w-[32ch] font-mono text-[11px] text-mute [overflow-wrap:anywhere]">{r.source_path}</p>
                      )}
                      {r.fingerprint && (
                        <p className="mt-0.5 font-mono text-[10.5px] text-mute" title={`Fingerprint ${r.fingerprint}`}>
                          fp {r.fingerprint.slice(0, 12)}
                          {r.fingerprint.length > 12 ? "…" : ""}
                        </p>
                      )}
                    </td>
                    <td>
                      {r.expired ? (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Tag tone="plain">Expired</Tag>
                          {r.expires !== null && <span className="text-label text-mute">{formatDate(r.expires)}</span>}
                        </div>
                      ) : expiring && r.days_remaining !== null ? (
                        <>
                          <Tag tone="caution">{expiryBadge(r.days_remaining)}</Tag>
                          {r.expires !== null && <p className="mt-1 text-[11px] text-mute">Ends {formatDate(r.expires)}</p>}
                        </>
                      ) : r.expires === null ? (
                        <Tag tone="plain">No expiry</Tag>
                      ) : (
                        <>
                          <p className="text-label text-paper">Expires {formatDate(r.expires)}</p>
                          {r.days_remaining !== null && (
                            <p className="mt-0.5 text-[11px] text-mute tabular-nums">
                              {expiryBadge(r.days_remaining)}
                            </p>
                          )}
                        </>
                      )}
                      <p className="mt-1 text-[11px] text-mute">Added {formatDate(r.created)}</p>
                    </td>
                    <td className="text-right">
                      <Button
                        variant="secondary"
                        size="sm"
                        type="button"
                        onClick={() => void revoke([r], key)}
                        disabled={revokeDisabled}
                        aria-label={`Revoke suppression for ${title} on ${label}`}
                      >
                        <ShieldOff aria-hidden="true" />
                        {revokingThis ? "Revoking…" : "Revoke"}
                      </Button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
