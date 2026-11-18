import { useCallback, useEffect, useState } from "react"
import { api } from "@/lib/api"
import type { ProfileInfo, ToolInfo } from "@/lib/scan"

// The tool check probes every installed tool (a few seconds), so one result is shared across screens.
let cache: Promise<ToolInfo[]> | null = null

export function loadTools(force = false): Promise<ToolInfo[]> {
  if (!cache || force) {
    cache = api<ToolInfo[]>("/api/tools")
    cache.catch(() => (cache = null)) // a failed check is retried on the next visit
  }
  return cache
}

export function useTools() {
  const [tools, setTools] = useState<ToolInfo[] | null>(null)
  const [error, setError] = useState("")
  const load = useCallback((force: boolean) => {
    setError("") // the old list stays on screen while a refresh runs, so the page does not flash "Checking tools"
    loadTools(force).then(setTools, (e: Error) => setError(e.message))
  }, [])
  useEffect(() => load(false), [load])
  return { tools, error, refresh: () => load(true) }
}

export function useProfiles() {
  const [profiles, setProfiles] = useState<ProfileInfo[] | null>(null)
  const [error, setError] = useState("")
  useEffect(() => {
    api<ProfileInfo[]>("/api/profiles").then(setProfiles, (e: Error) => setError(e.message))
  }, [])
  return { profiles, error }
}
