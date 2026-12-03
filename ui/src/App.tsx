import { useEffect, useState } from "react"
import { Navigate, Route, Routes, useSearchParams } from "react-router-dom"
import { Rail } from "@/components/Rail"
import { TokenGate } from "@/components/TokenGate"
import { useConnection } from "@/lib/connection"
import { getRailCollapsed, onPrefs, setRailCollapsed } from "@/lib/prefs"
import History from "@/pages/History"
import NewScan from "@/pages/NewScan"
import Results from "@/pages/Results"
import Scan from "@/pages/Scan"
import { needsSetup, setupSkipped } from "@/lib/setup"
import { useTools } from "@/lib/tools"
import { Page } from "@/pages/Placeholder"
import Settings from "@/pages/Settings"
import Setup from "@/pages/Setup"
import Tools from "@/pages/Tools"
import { cn } from "@/lib/utils"

/** Where the app opens: the setup screen when a default scan tool is missing (and the user has not skipped it), else New scan. */
function Home() {
  const { tools, error } = useTools()
  if (!tools && !error) return <Page title="ScanSeal" lead="Checking which scanners are installed." />
  return <Navigate to={tools && needsSetup(tools) ? "/setup" : "/new"} replace />
}

/** Backward-compatible redirect from /results(?scan=ID) to /scans(/ID). */
function LegacyResultsRedirect() {
  const [params] = useSearchParams()
  const scan = params.get("scan")
  if (scan && /^\d{1,9}$/.test(scan)) {
    const next = new URLSearchParams(params)
    next.delete("scan")
    const qs = next.toString()
    return <Navigate to={`/scans/${scan}${qs ? `?${qs}` : ""}`} replace />
  }
  return <Navigate to="/scans" replace />
}

/** Backward-compatible redirect from /history(?compare=ID&against=OLD) to /scans(/ID?tab=compare). */
function LegacyHistoryRedirect() {
  const [params] = useSearchParams()
  const compare = params.get("compare")
  if (compare && /^\d{1,9}$/.test(compare)) {
    const next = new URLSearchParams()
    next.set("tab", "compare")
    const against = params.get("against")
    if (against && /^\d{1,9}$/.test(against)) next.set("against", against)
    return <Navigate to={`/scans/${compare}?${next.toString()}`} replace />
  }
  return <Navigate to="/scans" replace />
}

export default function App() {
  const { link } = useConnection()
  const [collapsed, setCollapsed] = useState<boolean>(getRailCollapsed)
  const gated = link === "needs-token" || link === "offline"

  useEffect(() => onPrefs(() => setCollapsed(getRailCollapsed())), [])

  function toggleRail() {
    setRailCollapsed(!collapsed)
  }

  return (
    <div
      className={cn(
        "grid h-full grid-cols-[64px_1fr] transition-[grid-template-columns] duration-150",
        !collapsed && "lg:grid-cols-[220px_1fr]",
      )}
    >
      <Rail collapsed={collapsed} onToggle={toggleRail} />
      <main className="min-h-0 min-w-0 overflow-auto">
        {gated ? (
          <TokenGate />
        ) : (
          <Routes>
            <Route path="/" element={setupSkipped() ? <Navigate to="/new" replace /> : <Home />} />
            <Route path="setup" element={<Setup />} />
            <Route path="new" element={<NewScan />} />
            <Route path="scan" element={<Scan />} />
            <Route path="scans" element={<History />} />
            <Route path="scans/:id" element={<Results />} />
            <Route path="results" element={<LegacyResultsRedirect />} />
            <Route path="history" element={<LegacyHistoryRedirect />} />
            <Route path="tools" element={<Tools />} />
            <Route path="settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/new" replace />} />
          </Routes>
        )}
      </main>
    </div>
  )
}
