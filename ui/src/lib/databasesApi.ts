import { api } from "@/lib/api"
import type { DbRow, LatestRow, RefreshState } from "@/lib/databases"

/** Asks api.github.com and pypi.org (through the local API) for each installed tool's latest release. Only on a click. */
export const checkLatest = () => api<LatestRow[]>("/api/tools/latest", { method: "POST" })

export const getDatabases = () => api<DbRow[]>("/api/tools/databases")
export const startRefresh = (tools: string[]) => api<RefreshState>("/api/tools/databases/refresh", { method: "POST", body: JSON.stringify({ tools }) })
export const getRefresh = () => api<RefreshState>("/api/tools/databases/refresh")

/** What the exploitation-data cache holds (EPSS scores, CISA KEV catalog). `fetched` is a unix time; null = never downloaded. */
export interface EnrichStatus {
  epss: { fetched: number; date: string; rows: number } | null
  kev: { fetched: number; version: string; rows: number } | null
  errors?: { epss?: string; kev?: string }
}
export const getEnrichment = () => api<EnrichStatus>("/api/enrichment")
export const refreshEnrichment = () => api<EnrichStatus>("/api/enrichment/refresh", { method: "POST" })
