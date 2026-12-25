import {
  Check,
  Copy,
  Database,
  ExternalLink,
  FolderOpen,
  Info,
  Keyboard,
  Lock,
  Monitor,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Plus,
  RefreshCw,
  RotateCcw,
  SlidersHorizontal,
  Sun,
  Timer,
  Trash2,
  X,
  type LucideIcon,
} from "lucide-react"
import { useCallback, useEffect, useMemo, useState } from "react"
import { useNavigate } from "react-router-dom"
import { AISection } from "@/components/AISection"
import { Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import {
  buildDiagnostics,
  formatBytes,
  getDefaultLicenses,
  getDefaultProfile,
  getRailCollapsed,
  onPrefs,
  setDefaultLicenses,
  setNotifyDone,
  getNotifyDone,
  setDefaultProfile,
  setRailCollapsed,
  type DefaultProfile,
} from "@/lib/prefs"
import { resetSetup } from "@/lib/setup"
import { applyTheme, getTheme, onTheme, type Theme } from "@/lib/theme"
import { useTools } from "@/lib/tools"
import { cn } from "@/lib/utils"
import { APP_VERSION } from "@/lib/version"
import { Page } from "@/pages/Placeholder"

interface SystemInfo {
  version: string
  packaged: boolean
  python: string
  os: string
  license: string
  repo_url: string
  data_dir: string
  history_db: string
  db_bytes: number
  scan_count: number
  oldest_scan: number | null
}

interface AppLatest {
  current: string
  latest: string | null
  outdated: boolean | null
  release_url: string
  published_at: string | null
  error: string | null
}

interface PruneResult {
  deleted: number
  would_delete: number
  remaining: number
  db_bytes: number
}

interface ScanSettings {
  timeout_multiplier: number
  tool_timeouts: Record<string, number>
  exclude_paths: string[]
}

const SELECT =
  "h-9 min-w-0 rounded-md border border-line-strong bg-surface px-2.5 text-label font-medium text-paper transition-colors hover:border-field focus:border-primary"
const MULTIPLIERS = [0.5, 1.0, 1.5, 2.0, 3.0, 4.0] as const
const PHASE_TIMEOUT_NAMES = ["dast", "sast", "network", "dependency"] as const

const THEMES: { id: Theme; label: string; icon: LucideIcon }[] = [
  { id: "dark", label: "Dark", icon: Moon },
  { id: "light", label: "Light", icon: Sun },
  { id: "system", label: "System", icon: Monitor },
]

const PROFILES: { id: DefaultProfile; label: string; note: string }[] = [
  { id: "quick", label: "Quick", note: "Passive" },
  { id: "standard", label: "Standard", note: "Active" },
  { id: "deep", label: "Deep", note: "Thorough" },
]

const PRUNE_WINDOWS = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 180, label: "180 days" },
] as const

const SHORTCUTS: { keys: string[]; action: string; where: string }[] = [
  { keys: ["↓", "J"], action: "Select next finding", where: "Scans (Findings & Compare)" },
  { keys: ["↑", "K"], action: "Select previous finding", where: "Scans (Findings & Compare)" },
  { keys: ["Esc"], action: "Close open drawer, menu, or dialog", where: "Anywhere" },
]

function Kbd({ children }: { children: string }) {
  return (
    <kbd className="inline-flex min-w-6 items-center justify-center rounded border border-line-strong bg-well px-1.5 py-0.5 font-mono text-[11px] font-semibold text-paper shadow-[inset_0_-1px_0_var(--line)]">
      {children}
    </kbd>
  )
}

export default function Settings() {
  const nav = useNavigate()
  const { tools } = useTools()
  const [theme, setTheme] = useState<Theme>(getTheme)
  const [defaultProfile, setProfileState] = useState<DefaultProfile>(getDefaultProfile)
  const [defaultLicenses, setLicensesState] = useState<boolean>(getDefaultLicenses)
  const [railCollapsed, setRailState] = useState<boolean>(getRailCollapsed)
  const [notifyDone, setNotifyState] = useState<boolean>(getNotifyDone)

  const [system, setSystem] = useState<SystemInfo | null>(null)
  const [systemError, setSystemError] = useState("")
  const [checkingUpdate, setCheckingUpdate] = useState(false)
  const [updateInfo, setUpdateInfo] = useState<AppLatest | null>(null)
  const [copiedDiag, setCopiedDiag] = useState(false)
  const [copiedPath, setCopiedPath] = useState(false)
  const [folderNote, setFolderNote] = useState("")

  const [pruneDays, setPruneDays] = useState<number>(30)
  const [prunePreview, setPrunePreview] = useState<{ open: boolean; count: number; busy: boolean; note: string }>({
    open: false,
    count: 0,
    busy: false,
    note: "",
  })

  const [multiplier, setMultiplier] = useState("1")
  const [toolTimeouts, setToolTimeouts] = useState<Record<string, string>>({})
  const [excludePaths, setExcludePaths] = useState<string[]>([])
  const [excludeInput, setExcludeInput] = useState("")
  const [excludeError, setExcludeError] = useState("")
  const [addTimeoutTool, setAddTimeoutTool] = useState("")
  const [addTimeoutSeconds, setAddTimeoutSeconds] = useState("")
  const [timeoutAddError, setTimeoutAddError] = useState("")
  const [scanSettingsLoaded, setScanSettingsLoaded] = useState(false)
  const [scanSettingsLoading, setScanSettingsLoading] = useState(true)
  const [scanSettingsSaving, setScanSettingsSaving] = useState(false)
  const [scanSettingsError, setScanSettingsError] = useState("")
  const [scanSettingsNote, setScanSettingsNote] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => onTheme(() => setTheme(getTheme())), [])
  useEffect(
    () =>
      onPrefs(() => {
        setProfileState(getDefaultProfile())
        setLicensesState(getDefaultLicenses())
        setRailState(getRailCollapsed())
        setNotifyState(getNotifyDone())
      }),
    [],
  )

  const loadSystem = useCallback(() => {
    api<SystemInfo>("/api/system").then(
      (data) => {
        setSystem(data)
        setSystemError("")
      },
      (e: unknown) => setSystemError(e instanceof Error ? e.message : "Could not load system info."),
    )
  }, [])

  useEffect(() => {
    loadSystem()
  }, [loadSystem])

  const version = system?.version || APP_VERSION
  const installedCount = tools ? tools.filter((t) => t.installed).length : 0
  const totalTools = tools ? tools.length : 0

  async function checkUpdates() {
    setCheckingUpdate(true)
    try {
      const res = await api<AppLatest>("/api/app/latest", { method: "POST" })
      setUpdateInfo(res)
    } catch (e: unknown) {
      setUpdateInfo({
        current: version,
        latest: null,
        outdated: null,
        release_url: system?.repo_url ? `${system.repo_url}/releases` : "https://github.com/mirceas94/ScanSeal/releases",
        published_at: null,
        error: e instanceof Error ? e.message : "Update check failed.",
      })
    } finally {
      setCheckingUpdate(false)
    }
  }

  async function copyDiagnostics() {
    const text = buildDiagnostics({
      version,
      packaged: system?.packaged ?? false,
      os: system?.os ?? "",
      python: system?.python ?? "",
      installedTools: installedCount,
      totalTools,
    })
    try {
      await navigator.clipboard.writeText(text)
      setCopiedDiag(true)
      window.setTimeout(() => setCopiedDiag(false), 2000)
    } catch {
      setCopiedDiag(false)
    }
  }

  async function openDataFolder() {
    setFolderNote("")
    try {
      await api("/api/system/open-data-dir", { method: "POST" })
    } catch (e: unknown) {
      setFolderNote(e instanceof Error ? e.message : "Could not open folder.")
    }
  }

  async function copyDataPath() {
    if (!system?.data_dir) return
    try {
      await navigator.clipboard.writeText(system.data_dir)
      setCopiedPath(true)
      window.setTimeout(() => setCopiedPath(false), 2000)
    } catch {
      setCopiedPath(false)
    }
  }

  function rerunSetup() {
    resetSetup()
    nav("/setup")
  }

  async function previewPrune() {
    setPrunePreview((p) => ({ ...p, busy: true, note: "" }))
    try {
      const res = await api<PruneResult>("/api/history/prune", {
        method: "POST",
        body: JSON.stringify({ older_than_days: pruneDays, dry_run: true }),
      })
      if (res.would_delete === 0) {
        setPrunePreview({ open: false, count: 0, busy: false, note: `No scans older than ${pruneDays} days.` })
      } else {
        setPrunePreview({ open: true, count: res.would_delete, busy: false, note: "" })
      }
    } catch (e: unknown) {
      setPrunePreview({
        open: false,
        count: 0,
        busy: false,
        note: e instanceof Error ? e.message : "Could not check scan history.",
      })
    }
  }

  async function confirmPrune() {
    setPrunePreview((p) => ({ ...p, busy: true }))
    try {
      const res = await api<PruneResult>("/api/history/prune", {
        method: "POST",
        body: JSON.stringify({ older_than_days: pruneDays, dry_run: false }),
      })
      setPrunePreview({
        open: false,
        count: 0,
        busy: false,
        note: `Deleted ${res.deleted} ${res.deleted === 1 ? "scan" : "scans"}.`,
      })
      loadSystem()
    } catch (e: unknown) {
      setPrunePreview({
        open: false,
        count: 0,
        busy: false,
        note: e instanceof Error ? e.message : "Could not prune scan history.",
      })
    }
  }

  const applyScanSettings = useCallback((data: ScanSettings) => {
    setMultiplier(String(data.timeout_multiplier ?? 1))
    setToolTimeouts(Object.fromEntries(Object.entries(data.tool_timeouts ?? {}).map(([k, v]) => [k, String(v)])))
    setExcludePaths(Array.isArray(data.exclude_paths) ? [...data.exclude_paths] : [])
  }, [])

  const loadScanSettings = useCallback(() => {
    setScanSettingsLoading(true)
    setScanSettingsError("")
    api<ScanSettings>("/api/settings").then(
      (data) => {
        applyScanSettings(data)
        setScanSettingsLoaded(true)
        setScanSettingsLoading(false)
      },
      (e: unknown) => {
        setScanSettingsError(e instanceof Error && e.message ? e.message : "Could not load scan settings.")
        setScanSettingsLoading(false)
      },
    )
  }, [applyScanSettings])

  useEffect(() => {
    loadScanSettings()
  }, [loadScanSettings])

  const timeoutToolNames = useMemo(() => {
    const names = new Set<string>(tools?.map((t) => t.name) ?? [])
    for (const phase of PHASE_TIMEOUT_NAMES) names.add(phase)
    return [...names].sort((a, b) => a.localeCompare(b))
  }, [tools])

  function addTimeoutOverride() {
    setTimeoutAddError("")
    if (!addTimeoutTool) {
      setTimeoutAddError("Choose a tool first.")
      return
    }
    const raw = addTimeoutSeconds.trim()
    const secs = Number(raw)
    if (!raw || !Number.isInteger(secs) || secs < 90 || secs > 7200) {
      setTimeoutAddError("Timeout must be a whole number of seconds between 90 and 7200.")
      return
    }
    setToolTimeouts((prev) => ({ ...prev, [addTimeoutTool]: String(secs) }))
    setAddTimeoutTool("")
    setAddTimeoutSeconds("")
  }

  function removeTimeoutOverride(name: string) {
    setToolTimeouts((prev) => {
      const next = { ...prev }
      delete next[name]
      return next
    })
    setTimeoutAddError("")
  }

  function addExcludePattern() {
    const raw = excludeInput.trim()
    let pattern = raw.replace(/\\/g, "/")
    while (pattern.startsWith("./")) pattern = pattern.slice(2)
    if (!pattern) {
      setExcludeError("Enter a path pattern.")
      return
    }
    if (excludePaths.length >= 100) {
      setExcludeError("At most 100 exclude patterns are allowed.")
      return
    }
    if (pattern.startsWith("-")) {
      setExcludeError("Patterns cannot start with '-'.")
      return
    }
    if (pattern.startsWith("/") || /^[A-Za-z]:/.test(pattern) || pattern.split("/").includes("..")) {
      setExcludeError("Use a relative path: no drive letter, no leading '/', no '..'.")
      return
    }
    if (/[\x00-\x1f\x7f]/.test(pattern)) {
      setExcludeError("Pattern contains control characters.")
      return
    }
    if (excludePaths.includes(pattern)) {
      setExcludeError("That pattern is already listed.")
      return
    }
    setExcludePaths((prev) => [...prev, pattern])
    setExcludeInput("")
    setExcludeError("")
  }

  async function saveScanSettings() {
    setScanSettingsNote(null)
    const mult = Number(multiplier)
    if (!multiplier.trim() || !Number.isFinite(mult) || mult < 0.5 || mult > 4.0) {
      setScanSettingsNote({ ok: false, text: "Timeout multiplier must be a number between 0.5 and 4.0." })
      return
    }
    const parsedTimeouts: Record<string, number> = {}
    for (const [name, raw] of Object.entries(toolTimeouts)) {
      const secs = Number(raw)
      if (!raw.trim() || !Number.isInteger(secs) || secs < 90 || secs > 7200) {
        setScanSettingsNote({ ok: false, text: `Timeout for ${name} must be a whole number of seconds between 90 and 7200.` })
        return
      }
      parsedTimeouts[name] = secs
    }
    if (excludePaths.length > 100) {
      setScanSettingsNote({ ok: false, text: "At most 100 exclude patterns are allowed." })
      return
    }
    setScanSettingsSaving(true)
    try {
      const saved = await api<ScanSettings>("/api/settings", {
        method: "PUT",
        body: JSON.stringify({ timeout_multiplier: mult, tool_timeouts: parsedTimeouts, exclude_paths: excludePaths }),
      })
      applyScanSettings(saved)
      setScanSettingsNote({ ok: true, text: "Scan settings saved." })
    } catch (e: unknown) {
      setScanSettingsNote({ ok: false, text: e instanceof Error && e.message ? e.message : "Could not save scan settings." })
    } finally {
      setScanSettingsSaving(false)
    }
  }

  async function resetScanSettings() {
    setScanSettingsSaving(true)
    setScanSettingsNote(null)
    try {
      const data = await api<ScanSettings>("/api/settings/reset", { method: "POST" })
      applyScanSettings(data)
      setExcludeInput("")
      setExcludeError("")
      setAddTimeoutTool("")
      setAddTimeoutSeconds("")
      setTimeoutAddError("")
      setScanSettingsNote({ ok: true, text: "Scan settings reset to defaults." })
    } catch (e: unknown) {
      setScanSettingsNote({ ok: false, text: e instanceof Error && e.message ? e.message : "Could not reset scan settings." })
    } finally {
      setScanSettingsSaving(false)
    }
  }

  return (
    <Page title="Settings" lead="Appearance, scan defaults, local storage, version info, and optional AI assistance.">
      <div className="grid items-start gap-6 xl:grid-cols-2">
        {/* Left column: Theme, Scan Defaults, Storage & Data, Local API */}
        <div className="grid gap-6">
          <section aria-labelledby="theme" className="sheet grid gap-3.5 p-5">
            <div>
              <h2 id="theme" className="text-title font-bold text-paper">
                Theme
              </h2>
              <p className="mt-0.5 text-label text-mute">Midnight Blueprint dark is the default. Light mode uses Alabaster Blueprint.</p>
            </div>
            <div role="group" aria-labelledby="theme" className="grid grid-cols-3 gap-2">
              {THEMES.map(({ id, label, icon: Icon }) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={theme === id}
                  onClick={() => applyTheme(id)}
                  className={cn(
                    "flex h-10 cursor-pointer items-center justify-center gap-2 rounded-md border px-3 text-label font-semibold transition-colors",
                    theme === id
                      ? "border-primary bg-select text-primary-ink"
                      : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
                  )}
                >
                  <Icon className="size-4" aria-hidden="true" />
                  {label}
                </button>
              ))}
            </div>
          </section>

          <section aria-labelledby="defaults" className="sheet grid gap-4 p-5">
            <div>
              <h2 id="defaults" className="flex items-center gap-2 text-title font-bold text-paper">
                <SlidersHorizontal className="size-4 text-primary-ink" aria-hidden="true" />
                Scan defaults
              </h2>
              <p className="mt-0.5 text-label text-mute">Pre-selected whenever you open New scan. Stored locally in this app.</p>
            </div>

            <div className="grid gap-2">
              <span id="default-profile-label" className="text-label font-semibold text-paper">
                Default scan profile
              </span>
              <div role="group" aria-labelledby="default-profile-label" className="grid grid-cols-3 gap-2">
                {PROFILES.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    aria-pressed={defaultProfile === p.id}
                    onClick={() => setDefaultProfile(p.id)}
                    className={cn(
                      "flex cursor-pointer flex-col items-center justify-center rounded-md border px-3 py-2 text-label transition-colors",
                      defaultProfile === p.id
                        ? "border-primary bg-select text-primary-ink"
                        : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
                    )}
                  >
                    <span className="font-semibold">{p.label}</span>
                    <span className="text-[11px] opacity-80">{p.note}</span>
                  </button>
                ))}
              </div>
            </div>

            <div className="grid gap-2 border-t border-line pt-4">
              <span id="rail-layout-label" className="text-label font-semibold text-paper">
                Default sidebar layout
              </span>
              <div role="group" aria-labelledby="rail-layout-label" className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  aria-pressed={!railCollapsed}
                  onClick={() => setRailCollapsed(false)}
                  className={cn(
                    "flex h-9 cursor-pointer items-center justify-center gap-2 rounded-md border px-3 text-label font-semibold transition-colors",
                    !railCollapsed
                      ? "border-primary bg-select text-primary-ink"
                      : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
                  )}
                >
                  <PanelLeftOpen className="size-4" aria-hidden="true" />
                  Expanded
                </button>
                <button
                  type="button"
                  aria-pressed={railCollapsed}
                  onClick={() => setRailCollapsed(true)}
                  className={cn(
                    "flex h-9 cursor-pointer items-center justify-center gap-2 rounded-md border px-3 text-label font-semibold transition-colors",
                    railCollapsed
                      ? "border-primary bg-select text-primary-ink"
                      : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
                  )}
                >
                  <PanelLeftClose className="size-4" aria-hidden="true" />
                  Collapsed
                </button>
              </div>
            </div>

            <label className="flex cursor-pointer items-start gap-3 border-t border-line pt-4">
              <Checkbox checked={defaultLicenses} onChange={(e) => setDefaultLicenses(e.target.checked)} className="mt-0.5" />
              <span>
                <span className="text-label font-semibold text-paper">Include Trivy license notes by default</span>
                <span className="block text-label text-mute">
                  Turns on copyleft and unknown dependency license checks for folder and repository scans.
                </span>
              </span>
            </label>

            <label className="flex cursor-pointer items-start gap-3 border-t border-line pt-4">
              <Checkbox checked={notifyDone} onChange={(e) => setNotifyDone(e.target.checked)} className="mt-0.5" />
              <span>
                <span className="text-label font-semibold text-paper">Notify me when a scan finishes</span>
                <span className="block text-label text-mute">
                  Shows a Windows notification, flashes the taskbar button, and plays a sound, but only when ScanSeal is
                  minimised or behind another window.
                </span>
              </span>
            </label>
          </section>

          <section aria-labelledby="scan-limits" className="sheet grid gap-4 p-5">
            <div>
              <h2 id="scan-limits" className="flex items-center gap-2 text-title font-bold text-paper">
                <Timer className="size-4 text-primary-ink" aria-hidden="true" />
                Scan timeouts &amp; exclusions
              </h2>
              <p className="mt-0.5 text-label text-mute">Applies to every scan on this machine. Per-tool overrides win over the multiplier.</p>
            </div>

            {!scanSettingsLoaded ? (
              scanSettingsError && !scanSettingsLoading ? (
                <div
                  role="alert"
                  className="well flex flex-wrap items-center justify-between gap-2 px-3.5 py-3 text-label text-danger-ink"
                >
                  <span>Could not load scan settings: {scanSettingsError}</span>
                  <Button type="button" variant="secondary" size="sm" onClick={loadScanSettings} disabled={scanSettingsLoading}>
                    Try again
                  </Button>
                </div>
              ) : (
                <p role="status" className="text-label text-mute">
                  Loading scan settings…
                </p>
              )
            ) : (
              <>
                <div className="grid gap-2">
                  <span id="timeout-multiplier-label" className="text-label font-semibold text-paper">
                    Timeout multiplier
                  </span>
                  <div className="flex flex-wrap items-center gap-2">
                    <div
                      role="group"
                      aria-labelledby="timeout-multiplier-label"
                      className="inline-flex flex-wrap rounded-md border border-line-strong bg-well p-0.5"
                    >
                      {MULTIPLIERS.map((m) => {
                        const on = Number(multiplier) === m
                        return (
                          <button
                            key={m}
                            type="button"
                            aria-pressed={on}
                            onClick={() => setMultiplier(String(m))}
                            className={cn(
                              "cursor-pointer rounded px-2.5 py-1 text-label font-semibold tabular-nums transition-colors",
                              on ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
                            )}
                          >
                            {m.toFixed(1)}×
                          </button>
                        )
                      })}
                    </div>
                    <label className="inline-flex items-center gap-1.5 text-label text-mute">
                      Custom
                      <Input
                        type="number"
                        min={0.5}
                        max={4}
                        step={0.1}
                        value={multiplier}
                        onChange={(e) => setMultiplier(e.target.value)}
                        className="h-8 w-24 tabular-nums"
                        aria-label="Timeout multiplier value"
                      />
                      ×
                    </label>
                  </div>
                  <p className="text-label text-mute">
                    Multiplies default scanner timeouts (0.5 to 4.0). Per-tool overrides replace the multiplier; every tool gets at least 90 s.
                  </p>
                </div>

                <div className="grid gap-2 border-t border-line pt-4">
                  <span className="text-label font-semibold text-paper">Per-tool timeout overrides</span>
                  <p className="text-label text-mute">
                    Pin a specific tool or phase to an exact timeout in seconds (90–7200). Overrides win over the multiplier.
                  </p>
                  {Object.keys(toolTimeouts).length > 0 ? (
                    <ul className="well divide-y divide-line/70 px-3.5">
                      {Object.entries(toolTimeouts)
                        .sort(([a], [b]) => a.localeCompare(b))
                        .map(([name, secs]) => (
                          <li key={name} className="flex flex-wrap items-center gap-2 py-2.5">
                            <span className="min-w-0 flex-1 truncate font-semibold text-paper">{name}</span>
                            <Input
                              type="number"
                              min={90}
                              max={7200}
                              step={1}
                              value={secs}
                              onChange={(e) => setToolTimeouts((prev) => ({ ...prev, [name]: e.target.value }))}
                              className="h-8 w-24 font-mono tabular-nums"
                              aria-label={`Timeout in seconds for ${name}`}
                            />
                            <span className="text-label text-mute">s</span>
                            <Button
                              type="button"
                              variant="ghost"
                              size="icon"
                              className="size-8"
                              aria-label={`Remove timeout override for ${name}`}
                              onClick={() => removeTimeoutOverride(name)}
                            >
                              <Trash2 aria-hidden="true" />
                            </Button>
                          </li>
                        ))}
                    </ul>
                  ) : (
                    <p className="well px-3.5 py-2.5 text-label text-mute">
                      No per-tool overrides. All tools follow the multiplier.
                    </p>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      id="timeout-tool"
                      aria-label="Tool for timeout override"
                      className={SELECT}
                      value={addTimeoutTool}
                      onChange={(e) => {
                        setAddTimeoutTool(e.target.value)
                        setTimeoutAddError("")
                      }}
                    >
                      <option value="">Choose tool…</option>
                      {timeoutToolNames
                        .filter((name) => !(name in toolTimeouts))
                        .map((name) => (
                          <option key={name} value={name}>
                            {name}
                          </option>
                        ))}
                    </select>
                    <Input
                      type="number"
                      min={90}
                      max={7200}
                      step={1}
                      value={addTimeoutSeconds}
                      onChange={(e) => {
                        setAddTimeoutSeconds(e.target.value)
                        setTimeoutAddError("")
                      }}
                      placeholder="Seconds (90–7200)"
                      className="w-40 tabular-nums"
                      aria-label="Timeout seconds for new override"
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={addTimeoutOverride}
                      disabled={!addTimeoutTool || !addTimeoutSeconds.trim()}
                    >
                      <Plus aria-hidden="true" />
                      Add override
                    </Button>
                  </div>
                  {timeoutAddError && (
                    <p role="alert" className="text-label font-medium text-danger-ink">
                      {timeoutAddError}
                    </p>
                  )}
                </div>

                <div className="grid gap-2 border-t border-line pt-4">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="text-label font-semibold text-paper">Path exclusions</span>
                    <span className="font-mono text-[11px] text-mute tabular-nums">{excludePaths.length}/100</span>
                  </div>
                  <p className="text-label text-mute">
                    POSIX-relative globs such as{" "}
                    <code className="rounded bg-well px-1 py-0.5 text-paper">tests/fixtures/**</code> or{" "}
                    <code className="rounded bg-well px-1 py-0.5 text-paper">vendor/**</code>. These merge with any repo-local{" "}
                    <code className="rounded bg-well px-1 py-0.5 text-paper">.scanseal.toml</code> exclusions and are recorded on each scan for audit.
                  </p>
                  {excludePaths.length > 0 && (
                    <ul className="flex flex-wrap gap-1.5" aria-label="Excluded path patterns">
                      {excludePaths.map((pattern) => (
                        <li
                          key={pattern}
                          className="inline-flex max-w-full items-center gap-1 rounded border border-line-strong bg-surface px-2 py-0.5 font-mono text-[11.5px] text-paper"
                        >
                          <span className="min-w-0 truncate" title={pattern}>
                            {pattern}
                          </span>
                          <button
                            type="button"
                            aria-label={`Remove ${pattern} from path exclusions`}
                            onClick={() => setExcludePaths((prev) => prev.filter((p) => p !== pattern))}
                            className="cursor-pointer rounded text-mute hover:text-paper"
                          >
                            <X className="size-3" aria-hidden="true" />
                          </button>
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="flex flex-wrap items-center gap-2">
                    <Input
                      value={excludeInput}
                      onChange={(e) => {
                        setExcludeInput(e.target.value)
                        setExcludeError("")
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault()
                          addExcludePattern()
                        }
                      }}
                      placeholder="tests/fixtures/**"
                      aria-label="Add path exclusion pattern"
                      aria-invalid={!!excludeError}
                      className="min-w-[14rem] flex-1 font-mono"
                      spellCheck={false}
                      autoComplete="off"
                    />
                    <Button
                      type="button"
                      variant="secondary"
                      size="sm"
                      onClick={addExcludePattern}
                      disabled={!excludeInput.trim() || excludePaths.length >= 100}
                    >
                      <Plus aria-hidden="true" />
                      Add
                    </Button>
                  </div>
                  {excludeError && (
                    <p role="alert" className="text-label font-medium text-danger-ink">
                      {excludeError}
                    </p>
                  )}
                </div>

                <div className="grid gap-2 border-t border-line pt-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <Button type="button" size="sm" onClick={() => void saveScanSettings()} disabled={scanSettingsSaving}>
                      {scanSettingsSaving ? "Saving…" : "Save settings"}
                    </Button>
                    <Button type="button" variant="secondary" size="sm" onClick={() => void resetScanSettings()} disabled={scanSettingsSaving}>
                      <RotateCcw aria-hidden="true" />
                      Reset to defaults
                    </Button>
                  </div>
                  {scanSettingsNote && (
                    <p
                      role={scanSettingsNote.ok ? "status" : "alert"}
                      className={cn("text-label font-medium", scanSettingsNote.ok ? "text-safe-ink" : "text-danger-ink")}
                    >
                      {scanSettingsNote.text}
                    </p>
                  )}
                </div>
              </>
            )}
          </section>

          <section aria-labelledby="storage" className="sheet grid gap-4 p-5">
            <div>
              <h2 id="storage" className="flex items-center gap-2 text-title font-bold text-paper">
                <Database className="size-4 text-primary-ink" aria-hidden="true" />
                Storage & data
              </h2>
              <p className="mt-0.5 text-label text-mute">Scan history, suppressions, and local caches live inside your user profile folder.</p>
            </div>

            <div className="well grid gap-2 px-3.5 py-3 text-label">
              <div className="flex items-center justify-between gap-2">
                <span className="text-mute">Data folder</span>
                <span className="truncate font-mono text-paper" title={system?.data_dir ?? ""}>
                  {system?.data_dir ?? "…"}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 border-t border-line/70 pt-2">
                <span className="text-mute">Saved scans</span>
                <span className="font-mono text-paper tabular-nums">
                  {system ? `${system.scan_count} ${system.scan_count === 1 ? "scan" : "scans"} · ${formatBytes(system.db_bytes)}` : "…"}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" size="sm" onClick={openDataFolder} disabled={!system}>
                <FolderOpen aria-hidden="true" />
                Open data folder
              </Button>
              <Button variant="secondary" size="sm" onClick={copyDataPath} disabled={!system?.data_dir}>
                {copiedPath ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
                {copiedPath ? "Path copied" : "Copy path"}
              </Button>
              <Button variant="ghost" size="sm" onClick={rerunSetup}>
                <RotateCcw aria-hidden="true" />
                Re-run guided setup
              </Button>
            </div>
            {folderNote && (
              <p role="status" className="text-label text-danger-ink">
                {folderNote}
              </p>
            )}

            <div className="grid gap-2.5 border-t border-line pt-4">
              <span className="text-label font-semibold text-paper">Prune old scans</span>
              <div className="flex flex-wrap items-center gap-2">
                <div role="group" aria-label="Age threshold for pruning" className="inline-flex rounded-md border border-line-strong bg-well p-0.5">
                  {PRUNE_WINDOWS.map((w) => (
                    <button
                      key={w.days}
                      type="button"
                      aria-pressed={pruneDays === w.days}
                      onClick={() => {
                        setPruneDays(w.days)
                        setPrunePreview((p) => ({ ...p, note: "" }))
                      }}
                      className={cn(
                        "cursor-pointer rounded px-2.5 py-1 text-label font-semibold transition-colors",
                        pruneDays === w.days ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
                      )}
                    >
                      &gt; {w.label}
                    </button>
                  ))}
                </div>
                <Button variant="secondary" size="sm" onClick={previewPrune} disabled={prunePreview.busy || !system || system.scan_count === 0}>
                  <Trash2 aria-hidden="true" />
                  Prune scans…
                </Button>
              </div>
              {prunePreview.note && (
                <p role="status" className="text-label text-mute">
                  {prunePreview.note}
                </p>
              )}
            </div>
          </section>

          <section aria-labelledby="api" className="sheet grid gap-2.5 p-5">
            <h2 id="api" className="flex items-center gap-2 text-title font-bold text-paper">
              <Lock className="size-4 text-safe-ink" aria-hidden="true" />
              Local API & privacy
            </h2>
            <p className="text-label text-mute">
              The scanner runs strictly on this computer at <code className="rounded bg-well px-1.5 py-0.5 text-paper">127.0.0.1</code>, and every request carries a per-run session token. Nothing is transmitted to any external host except what you explicitly send through AI help or trigger via app/tool/database updates.
            </p>
          </section>
        </div>

        {/* Right column: About & Updates, AI help, Keyboard Shortcuts */}
        <div className="grid gap-6">
          <section aria-labelledby="about" className="sheet grid gap-4 p-5">
            <div className="flex flex-wrap items-start justify-between gap-2">
              <div>
                <h2 id="about" className="flex items-center gap-2 text-title font-bold text-paper">
                  <Info className="size-4 text-primary-ink" aria-hidden="true" />
                  About & updates
                </h2>
                <p className="mt-0.5 text-label text-mute">Version, runtime environment, and manual update check.</p>
              </div>
              <Tag tone="accent" className="font-mono normal-case tracking-normal">
                v{version}
              </Tag>
            </div>

            <dl className="well grid grid-cols-2 gap-x-4 gap-y-2 px-3.5 py-3 text-label">
              <div>
                <dt className="text-mute">Runtime</dt>
                <dd className="font-medium text-paper">{system ? (system.packaged ? "Packaged desktop" : "Source run") : "…"}</dd>
              </div>
              <div>
                <dt className="text-mute">Local API</dt>
                <dd className="font-mono text-paper">127.0.0.1</dd>
              </div>
              <div>
                <dt className="text-mute">Scanners</dt>
                <dd className="font-medium text-paper tabular-nums">
                  {tools ? `${installedCount} of ${totalTools} installed` : "Checking…"}
                </dd>
              </div>
              <div>
                <dt className="text-mute">License</dt>
                <dd className="font-medium text-paper">{system?.license ?? "MIT"}</dd>
              </div>
              {system && (
                <div className="col-span-2 border-t border-line/70 pt-2">
                  <dt className="text-mute">Environment</dt>
                  <dd className="font-mono text-[11.5px] text-paper">
                    {system.os} · Python {system.python}
                  </dd>
                </div>
              )}
            </dl>
            {systemError && <p className="text-label text-danger-ink">{systemError}</p>}

            <div className="flex flex-wrap items-center gap-2">
              <Button variant="secondary" size="sm" onClick={checkUpdates} disabled={checkingUpdate}>
                <RefreshCw className={cn(checkingUpdate && "animate-spin")} aria-hidden="true" />
                {checkingUpdate ? "Checking…" : "Check for app updates"}
              </Button>
              <Button variant="secondary" size="sm" onClick={copyDiagnostics}>
                {copiedDiag ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
                {copiedDiag ? "Diagnostics copied" : "Copy diagnostics"}
              </Button>
            </div>

            {updateInfo && (
              <div role="status" className="well flex flex-wrap items-center justify-between gap-2 px-3.5 py-2.5 text-label">
                {updateInfo.outdated === true ? (
                  <>
                    <span className="font-medium text-caution-ink">
                      Update available: <span className="font-mono">{updateInfo.latest}</span> (installed{" "}
                      <span className="font-mono">v{updateInfo.current}</span>)
                    </span>
                    <a
                      href={updateInfo.release_url}
                      target="_blank"
                      rel="noreferrer noopener"
                      className="inline-flex items-center gap-1 font-semibold text-primary-ink underline"
                    >
                      Download release
                      <ExternalLink className="size-3.5" aria-hidden="true" />
                    </a>
                  </>
                ) : updateInfo.outdated === false ? (
                  <span className="font-medium text-safe-ink">
                    {updateInfo.error
                      ? `Up to date on v${updateInfo.current} (${updateInfo.error})`
                      : `Up to date on v${updateInfo.current}${updateInfo.latest ? ` (latest ${updateInfo.latest})` : ""}.`}
                  </span>
                ) : (
                  <span className="text-mute">{updateInfo.error ?? "Could not determine the latest release."}</span>
                )}
              </div>
            )}
          </section>

          <AISection />

          <section aria-labelledby="shortcuts" className="sheet grid gap-3.5 p-5">
            <div>
              <h2 id="shortcuts" className="flex items-center gap-2 text-title font-bold text-paper">
                <Keyboard className="size-4 text-primary-ink" aria-hidden="true" />
                Keyboard shortcuts
              </h2>
              <p className="mt-0.5 text-label text-mute">Built-in triage navigation (inactive while typing in an input).</p>
            </div>
            <ul className="well divide-y divide-line/70 px-3.5 text-label">
              {SHORTCUTS.map((s) => (
                <li key={s.action} className="flex items-center justify-between gap-3 py-2.5">
                  <div>
                    <span className="font-medium text-paper">{s.action}</span>
                    <span className="ml-2 text-[11px] text-mute">{s.where}</span>
                  </div>
                  <span className="flex shrink-0 items-center gap-1.5">
                    {s.keys.map((k, idx) => (
                      <span key={k} className="inline-flex items-center gap-1.5">
                        {idx > 0 && <span className="text-[11px] text-mute">/</span>}
                        <Kbd>{k}</Kbd>
                      </span>
                    ))}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        </div>
      </div>

      <Dialog open={prunePreview.open} onOpenChange={(open) => !prunePreview.busy && setPrunePreview((p) => ({ ...p, open }))}>
        <DialogContent className="p-5">
          <DialogTitle>Delete old scans?</DialogTitle>
          <DialogDescription className="mt-2 text-label">
            This permanently deletes{" "}
            <strong className="text-paper">
              {prunePreview.count} {prunePreview.count === 1 ? "scan" : "scans"}
            </strong>{" "}
            older than {pruneDays} days and their stored findings from your local database. Suppressions and any running scan are kept.
          </DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="secondary" size="sm" disabled={prunePreview.busy} onClick={() => setPrunePreview((p) => ({ ...p, open: false }))}>
              Cancel
            </Button>
            <Button variant="danger" size="sm" disabled={prunePreview.busy} onClick={confirmPrune}>
              <Trash2 aria-hidden="true" />
              {prunePreview.busy ? "Deleting…" : `Delete ${prunePreview.count} ${prunePreview.count === 1 ? "scan" : "scans"}`}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </Page>
  )
}
