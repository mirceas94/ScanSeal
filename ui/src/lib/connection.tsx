import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react"
import { api, ApiError, getToken, setToken, type ScanStatus } from "@/lib/api"

export type Link = "checking" | "ready" | "needs-token" | "offline"

interface Connection {
  link: Link
  running: ScanStatus | null
  connect: (token: string) => Promise<boolean>
}

const Ctx = createContext<Connection | null>(null)

export function ConnectionProvider({ children }: { children: ReactNode }) {
  const [link, setLink] = useState<Link>("checking")
  const [running, setRunning] = useState<ScanStatus | null>(null)

  const check = useCallback(async (): Promise<Link> => {
    if (!getToken()) return "needs-token"
    try {
      await api("/api/profiles")
      return "ready"
    } catch (e) {
      return e instanceof ApiError && e.status === 401 ? "needs-token" : "offline"
    }
  }, [])

  useEffect(() => {
    let cancelled = false // per effect run, so a StrictMode remount cannot revive the first loop
    let timer: number
    const tick = async () => {
      const next = await check()
      if (cancelled) return
      setLink(next)
      if (next === "ready") {
        try {
          const cur = await api<ScanStatus | null>("/api/scans/current")
          if (!cancelled) setRunning(cur)
        } catch {
          /* next tick retries */
        }
      } else setRunning(null)
      if (!cancelled) timer = window.setTimeout(tick, next === "ready" ? 3000 : 5000)
    }
    tick()
    return () => {
      cancelled = true
      window.clearTimeout(timer)
    }
  }, [check])

  const connect = useCallback(
    async (token: string) => {
      setToken(token.trim())
      const next = await check()
      setLink(next)
      return next === "ready"
    },
    [check],
  )

  const value = useMemo(() => ({ link, running, connect }), [link, running, connect])
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function useConnection(): Connection {
  const v = useContext(Ctx)
  if (!v) throw new Error("useConnection outside ConnectionProvider")
  return v
}
