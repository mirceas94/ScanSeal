import { useEffect, useState } from "react"
import { Navigate, Route, Routes } from "react-router-dom"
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
  if (!tools && !error) return <Page title="Security Agent" lead="Checking which scanners are installed." />
  return <Navigate to={tools && needsSetup(tools) ? "/setup" : "/new"} replace />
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
            <Route path="results" element={<Results />} />
            <Route path="history" element={<History />} />
            <Route path="tools" element={<Tools />} />
            <Route path="settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/new" replace />} />
          </Routes>
        )}
      </main>
    </div>
  )
}
