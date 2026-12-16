import { ChevronRight, Database, Download, RefreshCw, Trash2, Wrench } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { Link } from "react-router-dom"
import { ConfirmRemove } from "@/components/ConfirmRemove"
import { DatabaseSection } from "@/components/DatabaseSection"
import { ExploitDataSection } from "@/components/ExploitDataSection"
import { InstallProgress } from "@/components/InstallProgress"
import { Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import type { LatestRow } from "@/lib/databases"
import { checkLatest } from "@/lib/databasesApi"
import { type InstallState, getInstall, startInstall, startInstallMany, startUpgrade } from "@/lib/install"
import { installProgress } from "@/lib/installProgress"
import type { ToolInfo } from "@/lib/scan"
import { useTools } from "@/lib/tools"
import { cn } from "@/lib/utils"
import { Empty, Page } from "@/pages/Placeholder"

const LEAD = "Manage local security scanners, rule databases, and exploitation feeds."
const COLLAPSED_KEY = "sa-tools-collapsed"

function loadCollapsed(): Set<string> {
  try {
    return new Set(JSON.parse(localStorage.getItem(COLLAPSED_KEY) || "[]") as string[])
  } catch {
    return new Set()
  }
}

const GROUPS: { phase: ToolInfo["phase"]; title: string }[] = [
  { phase: "network", title: "Network" },
  { phase: "sast", title: "Source code" },
  { phase: "dependency", title: "Dependencies" },
  { phase: "dast", title: "Web app" },
]

const target = (t: ToolInfo) => t.hint.target ?? ""
const appUpdates = (t: ToolInfo) => Boolean(t.winget || t.managed || t.own_copy)

function updateCommand(t: ToolInfo): string {
  const pkg = t.pip_pin || t.pip
  if (t.winget) return `winget upgrade --id ${t.winget} --exact`
  if (t.managed) return `pip install --upgrade ${pkg} (in the app's own Python environment)`
  if (pkg) return `python -m pip install --upgrade ${pkg}`
  return t.url ?? ""
}

function ToolRow({
  t,
  install,
  busy,
  onInstall,
  onUpdate,
  onRemove,
  latest,
  picked,
  onPick,
}: {
  t: ToolInfo
  install: InstallState
  busy: boolean
  onInstall: (t: ToolInfo) => void
  onUpdate: (t: ToolInfo) => void
  onRemove: (t: ToolInfo) => void
  latest?: LatestRow
  picked: boolean
  onPick: (t: ToolInfo) => void
}) {
  const cmd = t.hint.command || t.hint.url
  const what = target(t)
  const mine = what !== "" && install.tool === what
  return (
    <li className="grid gap-1.5 border-b border-line px-4 py-3.5 transition-colors last:border-b-0 hover:bg-surface/40">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
        {!t.installed && what !== "" && (
          <Checkbox checked={picked} onChange={() => onPick(t)} disabled={busy} aria-label={`Select ${t.title || t.name} to install`} />
        )}
        <span className="font-bold text-paper">{t.title || t.name}</span>
        <Tag tone={t.installed ? "safe" : "warn"}>{t.installed ? "Installed" : "Missing"}</Tag>
        {t.installed && t.version && <span className="font-mono text-label tabular-nums text-mute">{t.version}</span>}
        {t.installed && latest?.outdated === true && <Tag tone="caution">Update: {latest.latest}</Tag>}
        {t.installed && latest?.outdated === false && <Tag tone="safe">Latest</Tag>}
        {t.active && <Tag tone="caution">Active scan</Tag>}
        {t.opt_in && <Tag>Opt-in</Tag>}
        {t.removable && (
          <Button variant="secondary" size="sm" className="ml-auto" onClick={() => onRemove(t)} disabled={busy} aria-label={`Remove ${t.title || t.name}`}>
            <Trash2 aria-hidden="true" />
            Remove
          </Button>
        )}
        {!t.installed && what !== "" && (
          <Button variant="secondary" size="sm" className="ml-auto" onClick={() => onInstall(t)} disabled={busy}>
            <Download aria-hidden="true" />
            {t.venv_broken ? "Repair" : what === "java" ? "Install Java" : "Install"}
          </Button>
        )}
      </div>
      {t.purpose && <p className="max-w-[65ch] text-label text-mute">{t.purpose}</p>}
      {t.installed && (latest?.outdated === true || latest?.pinned_newer === true) && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2 pt-0.5">
          <p className="min-w-0 flex-[1_1_16rem] text-label text-mute">
            {latest?.pinned_newer ? (
              `This app ships ${latest.pinned}, verified against a fixed SHA-256 before replacing yours.`
            ) : t.own_copy ? (
              "Update installs ScanSeal's own copy and uses that one. The copy you installed stays as it is."
            ) : latest?.pinned ? (
              <>
                ScanSeal only installs versions it has a checksum for, so this one comes with a later ScanSeal release. Release page:{" "}
                <code className="rounded bg-well px-1.5 py-0.5 text-primary-ink [overflow-wrap:anywhere]">{t.url}</code>
              </>
            ) : (
              <>
                {t.winget || t.pip ? "Update: " : "Get it: "}
                <code className="rounded bg-well px-1.5 py-0.5 text-primary-ink [overflow-wrap:anywhere]">{updateCommand(t)}</code>
              </>
            )}
          </p>
          {(appUpdates(t) || latest?.pinned_newer) && (
            <Button variant="secondary" size="sm" onClick={() => onUpdate(t)} disabled={busy}>
              <Download aria-hidden="true" />
              Update
            </Button>
          )}
        </div>
      )}
      {!t.installed && t.venv_broken && <p className="text-label text-caution-ink">Its Python was removed. Repair rebuilds its isolated environment.</p>}
      {!t.installed && !t.venv_broken && cmd && (
        <details className="text-label">
          <summary className="w-fit cursor-pointer text-mute hover:text-paper">{what ? "Show install command" : "How to install manually"}</summary>
          <code className="well mt-1.5 block px-2.5 py-1.5 text-primary-ink [overflow-wrap:anywhere]">{cmd}</code>
        </details>
      )}
      {!t.installed && !t.venv_broken && !cmd && <p className="text-label text-mute">Install it with your system package manager, then press Check again.</p>}
      {mine && install.state === "running" && (
        <p role="status" className="text-label text-primary-ink">
          {t.hint.method === "download" ? "Downloading and verifying SHA-256. This can take a few minutes…" : "Installing. Windows may ask for permission; this can take a few minutes…"}
        </p>
      )}
      {mine && install.state === "failed" && (
        <div role="alert" className="text-label">
          <p className="font-semibold text-danger-ink">The install did not finish.</p>
          {install.output && <pre className="well mt-1.5 whitespace-pre-wrap p-2.5 text-mute [overflow-wrap:anywhere]">{install.output}</pre>}
        </div>
      )}
    </li>
  )
}

interface ConfirmProps {
  tool: ToolInfo | null
  starting: boolean
  error: string
  onCancel: () => void
  onConfirm: () => void
}

function ConfirmInstall({ tool, starting, error, onCancel, onConfirm }: ConfirmProps) {
  return (
    <Dialog open={tool !== null} onOpenChange={(o) => !o && !starting && onCancel()}>
      <DialogContent>
        {tool && (
          <>
            <div className="px-5 pb-3 pt-5">
              <DialogTitle>Install {tool.hint.target === "java" ? "Java" : tool.title || tool.name}?</DialogTitle>
              <DialogDescription className="mt-1.5">
                {tool.hint.method === "pip"
                  ? "This creates an isolated Python environment for this tool inside the ScanSeal folder and installs it with pip. Nothing else on this computer changes."
                  : tool.hint.method === "download"
                    ? "Downloads one release file from GitHub, verifies its SHA-256 fingerprint, and saves only the binary inside the ScanSeal folder. No admin rights required."
                    : "Installs software on this computer via package manager. Accepts the package license agreement; Windows may ask for permission and update PATH."}
              </DialogDescription>
            </div>
            <div className="px-5 pb-4">
              <p className="caps mb-1.5">
                {tool.hint.method === "pip" ? "Commands to run" : tool.hint.method === "download" ? "Action" : "Exact command"}
              </p>
              <code className="well block px-3 py-2 text-label text-primary-ink [overflow-wrap:anywhere]">{tool.hint.command}</code>
              {error && (
                <p role="alert" className="mt-3 text-label font-semibold text-danger-ink">
                  {error}
                </p>
              )}
            </div>
            <div className="flex justify-end gap-2 border-t border-line bg-well/50 px-5 py-3.5">
              <Button variant="secondary" onClick={onCancel} disabled={starting}>
                Cancel
              </Button>
              <Button onClick={onConfirm} disabled={starting}>
                {starting ? "Starting…" : "Install"}
              </Button>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}

function ConfirmInstallMany({ tools, starting, error, onCancel, onConfirm }: Omit<ConfirmProps, "tool"> & { tools: ToolInfo[] }) {
  return (
    <Dialog open={tools.length > 0} onOpenChange={(o) => !o && !starting && onCancel()}>
      <DialogContent>
        <div className="px-5 pb-3 pt-5">
          <DialogTitle>Install {tools.length} tools?</DialogTitle>
          <DialogDescription className="mt-1.5">
            Tools install sequentially because Windows runs one installer at a time. A failure does not stop the rest. Python tools use isolated environments and downloads are SHA-256 verified.
          </DialogDescription>
        </div>
        <ul className="grid max-h-64 gap-2 overflow-y-auto px-5 pb-4">
          {tools.map((t) => (
            <li key={t.name} className="well grid gap-0.5 px-3 py-2">
              <span className="font-bold text-paper">{t.hint.target === "java" ? "Java" : t.title || t.name}</span>
              <code className="text-label text-mute [overflow-wrap:anywhere]">{t.hint.command}</code>
            </li>
          ))}
          {error && (
            <li role="alert" className="text-label font-semibold text-danger-ink">
              {error}
            </li>
          )}
        </ul>
        <div className="flex justify-end gap-2 border-t border-line bg-well/50 px-5 py-3.5">
          <Button variant="secondary" onClick={onCancel} disabled={starting}>
            Cancel
          </Button>
          <Button onClick={onConfirm} disabled={starting}>
            {starting ? "Starting…" : `Install ${tools.length} tools`}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

export default function Tools() {
  const { tools, error, refresh } = useTools()
  const [tab, setTab] = useState<"scanners" | "data">("scanners")
  const [install, setInstall] = useState<InstallState>({ state: "idle" })
  const [confirm, setConfirm] = useState<ToolInfo | null>(null)
  const [removing, setRemoving] = useState<ToolInfo | null>(null)
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [confirmMany, setConfirmMany] = useState(false)
  const [withOptIn, setWithOptIn] = useState(false)
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState("")
  const [note, setNote] = useState("")
  const [latest, setLatest] = useState<Record<string, LatestRow>>({})
  const [checking, setChecking] = useState(false)
  const [latestError, setLatestError] = useState("")
  const [dismissed, setDismissed] = useState(false)
  const [showQueue, setShowQueue] = useState<boolean | null>(null)
  const [collapsed, setCollapsed] = useState<Set<string>>(loadCollapsed)

  const toggleSection = (key: string) =>
    setCollapsed((c) => {
      const next = new Set(c)
      if (!next.delete(key)) next.add(key)
      try {
        localStorage.setItem(COLLAPSED_KEY, JSON.stringify([...next]))
      } catch {
        /* ignore */
      }
      return next
    })
  const fresh = () => {
    setDismissed(false)
    setShowQueue(null)
  }
  const refreshRef = useRef(refresh)
  refreshRef.current = refresh
  const lastDoneCount = useRef(0)

  useEffect(() => {
    getInstall().then(setInstall, () => undefined)
  }, [])

  useEffect(() => {
    if (install.state !== "running") return
    lastDoneCount.current = (install.queue ?? []).filter((q) => q.state === "done").length
    const id = window.setInterval(() => {
      getInstall().then(
        (s) => {
          setInstall(s)
          const doneList = (s.queue ?? []).filter((q) => q.state === "done").map((q) => q.tool)
          if (doneList.length > lastDoneCount.current) {
            lastDoneCount.current = doneList.length
            refreshRef.current()
          }
          if (s.state === "done") {
            setNote("Finished. If a tool still shows Missing, close and reopen ScanSeal so Windows picks up the updated PATH.")
          }
          if (s.state !== "running") {
            refreshRef.current()
            const done = new Set([...doneList, ...(s.state === "done" && s.tool ? [s.tool] : [])])
            if (done.size) setLatest((l) => Object.fromEntries(Object.entries(l).filter(([name]) => !done.has(name))))
          }
        },
        () => undefined,
      )
    }, 2000)
    return () => window.clearInterval(id)
  }, [install.state])

  const begin = async () => {
    if (!confirm) return
    setStarting(true)
    setStartError("")
    try {
      setInstall(await startInstall(target(confirm)))
      fresh()
      setNote("")
      setConfirm(null)
    } catch (e) {
      setStartError((e as Error).message)
    } finally {
      setStarting(false)
    }
  }
  const pick = (t: ToolInfo) =>
    setPicked((p) => {
      const next = new Set(p)
      if (!next.delete(target(t))) next.add(target(t))
      return next
    })
  const beginMany = async () => {
    setStarting(true)
    setStartError("")
    try {
      setInstall(await startInstallMany([...picked]))
      fresh()
      setNote("")
      setPicked(new Set())
      setWithOptIn(false)
      setConfirmMany(false)
    } catch (e) {
      setStartError((e as Error).message)
    } finally {
      setStarting(false)
    }
  }
  const checkUpdates = async () => {
    setChecking(true)
    setLatestError("")
    try {
      setLatest(Object.fromEntries((await checkLatest()).map((r) => [r.name, r])))
    } catch (e) {
      setLatestError((e as Error).message || "The check did not finish. Are you online?")
    } finally {
      setChecking(false)
    }
  }
  const update = async (names: string[]) => {
    setLatestError("")
    setNote("")
    try {
      setInstall(await startUpgrade(names))
      fresh()
    } catch (e) {
      setLatestError((e as Error).message)
    }
  }
  const ask = (t: ToolInfo) => {
    setStartError("")
    setConfirm(t)
  }
  const removed = (t: ToolInfo, data: string[], extra: string) => {
    setRemoving(null)
    setNote(`${t.title || t.name} removed. ${data.length > 0 ? "Its data folders were deleted too. " : ""}${extra ? `${extra}. ` : ""}Your scan history is untouched.`)
    setLatest((l) => Object.fromEntries(Object.entries(l).filter(([name]) => name !== t.name)))
    refreshRef.current()
  }

  if (error)
    return (
      <Page title="Tools" lead={LEAD}>
        <Empty title="Tool status could not be loaded" kind="problem">
          {error}{" "}
          <button type="button" onClick={refresh} className="font-semibold text-primary-ink underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (!tools)
    return (
      <Page title="Tools" lead={LEAD}>
        <Empty title="Checking tools" kind="busy">Probing each installed scanner for its version…</Empty>
      </Page>
    )

  const missing = tools.filter((t) => t.in_scan && !t.installed).length
  const installedCount = tools.filter((t) => t.installed).length
  const totalTools = tools.length
  const installable = tools.filter((t) => !t.installed && target(t) !== "")
  const chosen = installable.filter((t) => picked.has(target(t)))
  const nameOf = (x: string) => tools.find((t) => target(t) === x || t.name === x)?.title || x
  const updatable = tools.filter((t) => t.installed && latest[t.name] && ((appUpdates(t) && latest[t.name].outdated === true) || latest[t.name].pinned_newer === true))
  const outdatedByHand = tools.filter((t) => t.installed && latest[t.name]?.outdated === true && !updatable.includes(t)).length
  const finished = !!install.queue && install.state !== "running"
  const done = installProgress(install)
  const queueOpen = showQueue ?? done.failed > 0
  const sections = [
    ...GROUPS.map((g) => ({ key: g.phase as string, title: g.title, rows: tools.filter((t) => t.in_scan && t.phase === g.phase) })),
    { key: "other", title: "Other tools", rows: tools.filter((t) => !t.in_scan) },
  ].filter((g) => g.rows.length > 0)
  // Pair sections into two balanced vertical stacks so short categories (Network) never leave an empty gap beneath them,
  // and collapsing a section never causes cards to jump across columns.
  const leftKeys = new Set(["network", "dependency", "other"])
  const leftSections = sections.filter((s) => leftKeys.has(s.key))
  const rightSections = sections.filter((s) => !leftKeys.has(s.key))
  const sourceRunNote = missing > 0 && installable.length === 0 && tools.every((t) => !t.removable)

  return (
    <Page
      title="Tools"
      lead={LEAD}
      actions={
        <>
          <Button variant="secondary" size="sm" onClick={checkUpdates} disabled={checking}>
            <Download aria-hidden="true" />
            {checking ? "Checking…" : "Check for updates"}
          </Button>
          <Button variant="secondary" size="sm" onClick={refresh}>
            <RefreshCw aria-hidden="true" />
            Check again
          </Button>
        </>
      }
    >
      <div className="grid gap-5">
        {/* Clean View Tabs + Inventory Summary */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div role="tablist" aria-label="Tools view" className="inline-flex rounded-lg border border-line-strong bg-panel p-1">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "scanners"}
              onClick={() => setTab("scanners")}
              className={cn(
                "inline-flex cursor-pointer items-center gap-2 rounded-md px-3.5 py-1.5 text-label font-semibold transition-colors",
                tab === "scanners" ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
              )}
            >
              <Wrench className="size-3.5" aria-hidden="true" />
              Scanners &amp; tools
              <span className="font-mono text-[11px] tabular-nums opacity-85">
                {installedCount}/{totalTools}
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "data"}
              onClick={() => setTab("data")}
              className={cn(
                "inline-flex cursor-pointer items-center gap-2 rounded-md px-3.5 py-1.5 text-label font-semibold transition-colors",
                tab === "data" ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
              )}
            >
              <Database className="size-3.5" aria-hidden="true" />
              Databases &amp; feeds
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 text-label tabular-nums" aria-live="polite">
            <Tag tone={missing ? "caution" : "safe"}>{missing ? `${missing} missing` : "All scanners ready"}</Tag>
            {missing > 0 && (
              <Link to="/setup" className="font-semibold text-primary-ink underline">
                Guided setup →
              </Link>
            )}
          </div>
        </div>

        {tab === "data" ? (
          <div className="grid items-start gap-6 xl:grid-cols-2">
            <DatabaseSection />
            <ExploitDataSection />
          </div>
        ) : (
          <>
            {(installable.length > 1 || chosen.length > 0 || updatable.length > 1) && (
              <div className="sheet flex flex-wrap items-center gap-3 px-4 py-3">
                {installable.length > 1 && (
                  <>
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setPicked(new Set(installable.filter((t) => withOptIn || !t.opt_in).map(target)))}
                      disabled={install.state === "running"}
                    >
                      Select all missing ({installable.filter((t) => withOptIn || !t.opt_in).length} of {installable.length})
                    </Button>
                    {installable.some((t) => t.opt_in) && (
                      <label className="flex cursor-pointer items-center gap-2 text-label text-mute">
                        <Checkbox
                          checked={withOptIn}
                          disabled={install.state === "running"}
                          onChange={() => {
                            const on = !withOptIn
                            setWithOptIn(on)
                            setPicked((p) => {
                              const next = new Set(p)
                              for (const t of installable) if (on) next.add(target(t)); else if (t.opt_in) next.delete(target(t))
                              return next
                            })
                          }}
                          aria-label="Include opt-in tools"
                        />
                        Include opt-in tools
                      </label>
                    )}
                  </>
                )}
                {chosen.length > 0 && (
                  <Button
                    size="sm"
                    onClick={() => {
                      setStartError("")
                      setConfirmMany(true)
                    }}
                    disabled={install.state === "running"}
                  >
                    <Download aria-hidden="true" />
                    Install {chosen.length} selected
                  </Button>
                )}
                {updatable.length > 1 && (
                  <Button size="sm" onClick={() => update(updatable.map((t) => t.name))} disabled={install.state === "running"}>
                    <Download aria-hidden="true" />
                    Update {updatable.length} tools
                  </Button>
                )}
              </div>
            )}

            {outdatedByHand > 0 && (
              <p className="max-w-[65ch] text-label text-mute">
                {outdatedByHand} more {outdatedByHand === 1 ? "tool has" : "tools have"} a newer release managed outside ScanSeal.
              </p>
            )}
            {latestError && (
              <p role="alert" className="text-label font-semibold text-danger-ink">
                {latestError}
              </p>
            )}
            {install.state === "running" && <InstallProgress state={install} titles={nameOf} />}
            {finished && !dismissed && (
              <div className="sheet flex flex-wrap items-center gap-3 px-4 py-3">
                <p className="text-label font-semibold tabular-nums text-paper" role="status">
                  Last install: {done.finished - done.failed} of {done.total} installed
                  {done.failed ? `, ${done.failed} did not finish` : ""}
                </p>
                <Button variant="secondary" size="sm" aria-expanded={queueOpen} onClick={() => setShowQueue(!queueOpen)}>
                  {queueOpen ? "Hide details" : "Show details"}
                </Button>
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setDismissed(true)
                    setNote("")
                  }}
                >
                  Dismiss
                </Button>
              </div>
            )}
            {install.queue && (install.state === "running" || (queueOpen && !dismissed)) && (
              <ul className="sheet overflow-hidden" aria-live="polite" aria-label="Install and update progress">
                {install.queue.map((q) => (
                  <li key={q.tool} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <span className="font-bold text-paper">{tools.find((t) => t.name === q.tool)?.title || q.tool}</span>
                      <Tag tone={q.state === "done" ? "safe" : q.state === "failed" ? "warn" : q.state === "running" ? "accent" : "plain"}>
                        {{ waiting: "Waiting", running: "Working", done: "Done", failed: "Did not finish" }[q.state]}
                      </Tag>
                    </div>
                    {q.note && q.state === "done" && <p className="text-label text-mute">{q.note}</p>}
                    {q.output && q.state === "failed" && <pre className="well whitespace-pre-wrap p-2.5 text-label text-mute [overflow-wrap:anywhere]">{q.output}</pre>}
                  </li>
                ))}
              </ul>
            )}
            {note && (
              <p role="status" className="max-w-[65ch] text-label text-safe-ink">
                {note}
              </p>
            )}

            {sourceRunNote && (
              <p className="sheet px-4 py-3 text-label text-mute">
                Running from source: one-click <strong className="text-paper">Install</strong> and <strong className="text-paper">Remove</strong> buttons for pip and downloaded scanners are active in the packaged desktop app (<code className="rounded bg-well px-1.5 py-0.5 text-primary-ink">ScanSeal.exe</code>), which manages isolated tool folders.
              </p>
            )}

            <p className="max-w-[76ch] text-label text-mute">
              Check for updates queries <code className="rounded bg-well px-1 py-0.5 text-paper">api.github.com</code> and <code className="rounded bg-well px-1 py-0.5 text-paper">pypi.org</code> using public tool names only. Nothing updates until you click Update. Tools you installed yourself never show a Remove button.
            </p>

            {/* Balanced two-column stacks (no empty row holes and no column-jumping when collapsing) */}
            <div className="grid min-w-0 items-start gap-6 xl:grid-cols-2">
              {[leftSections, rightSections].map((col, ci) => (
                <div key={ci} className="grid min-w-0 gap-6">
                  {col.map((g) => {
                    const open = !collapsed.has(g.key)
                    return (
                      <section key={g.key} aria-label={g.title} className="grid min-w-0 gap-2.5">
                        <h2 className="caps">
                          <button
                            type="button"
                            className="flex cursor-pointer items-center gap-2 rounded-sm text-paper hover:text-primary-ink"
                            aria-expanded={open}
                            aria-controls={`tools-${g.key}`}
                            onClick={() => toggleSection(g.key)}
                          >
                            <ChevronRight aria-hidden="true" className={`size-4 text-mute transition-transform motion-reduce:transition-none ${open ? "rotate-90" : ""}`} />
                            {g.title}
                            <span className="font-mono font-normal normal-case tracking-normal text-mute tabular-nums">
                              {g.rows.filter((t) => t.installed).length}/{g.rows.length}
                            </span>
                          </button>
                        </h2>
                        {open && (
                          <ul id={`tools-${g.key}`} className="sheet min-w-0 overflow-hidden">
                            {g.rows.map((t) => (
                              <ToolRow
                                key={t.name}
                                t={t}
                                install={install}
                                busy={install.state === "running"}
                                onInstall={ask}
                                onUpdate={(x) => update([x.name])}
                                onRemove={setRemoving}
                                latest={latest[t.name]}
                                picked={picked.has(target(t))}
                                onPick={pick}
                              />
                            ))}
                          </ul>
                        )}
                      </section>
                    )
                  })}
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      <ConfirmInstall tool={confirm} starting={starting} error={startError} onCancel={() => setConfirm(null)} onConfirm={begin} />
      <ConfirmRemove tool={removing} onCancel={() => setRemoving(null)} onDone={removed} />
      <ConfirmInstallMany tools={confirmMany ? chosen : []} starting={starting} error={startError} onCancel={() => setConfirmMany(false)} onConfirm={beginMany} />
    </Page>
  )
}
