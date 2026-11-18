import { ChevronRight, Download, RefreshCw, Trash2 } from "lucide-react"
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
import { Empty, Page } from "@/pages/Placeholder"

const LEAD = "Which scanners are installed, and how to add the missing ones."
const COLLAPSED_KEY = "sa-tools-collapsed" // which categories this viewer folded; a convenience, so failures are ignored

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

/** What the Install button asks the local API for, or "" when this tool can only be installed by hand. */
const target = (t: ToolInfo) => t.hint.target ?? ""

/** The app runs the update itself: winget tools, and pip tools in its own venv. */
const appUpdates = (t: ToolInfo) => Boolean(t.winget || t.managed)

/** What an update runs (the app runs it for you when appUpdates), or what to run by hand. */
function updateCommand(t: ToolInfo): string {
  if (t.winget) return `winget upgrade --id ${t.winget} --exact`
  if (t.managed) return `pip install --upgrade ${t.pip} (in the app's own Python environment)`
  if (t.pip) return `python -m pip install --upgrade ${t.pip}`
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
    <li className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        {!t.installed && what !== "" && <Checkbox checked={picked} onChange={() => onPick(t)} disabled={busy} aria-label={`Select ${t.title || t.name} to install`} />}
        <span className="font-bold">{t.title || t.name}</span>
        <Tag tone={t.installed ? "safe" : "warn"}>{t.installed ? "Installed" : "Missing"}</Tag>
        {t.installed && t.version && <span className="text-label tabular-nums text-mute">{t.version}</span>}
        {t.installed && latest?.outdated === true && <Tag tone="caution">Update available: {latest.latest}</Tag>}
        {t.installed && latest?.outdated === false && <Tag tone="safe">Latest</Tag>}
        {t.active && <Tag tone="caution">Active scan</Tag>}
        {t.opt_in && <Tag>Opt-in</Tag>}
        {t.removable && (
          <Button variant="secondary" size="sm" className="ml-auto" onClick={() => onRemove(t)} disabled={busy} aria-label={`Remove ${t.title || t.name}`}>
            <Trash2 aria-hidden="true" />
            Remove
          </Button>
        )}
        {t.installed && !t.removable && <span className="ml-auto text-label text-mute">Installed by you: the app does not remove it</span>}
      </div>
      {t.purpose && <p className="max-w-[65ch] text-label text-mute">{t.purpose}</p>}
      {t.installed && (latest?.outdated === true || latest?.pinned_newer === true) && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <p className="min-w-0 flex-[1_1_16rem] text-label">
            {latest?.pinned_newer ? (
              `This app ships ${latest.pinned}, checked against a fixed SHA-256 before it replaces yours.`
            ) : (
              <>
                {t.winget ? "Update: " : t.pip ? "Update: " : "Get it: "}
                <code className="[overflow-wrap:anywhere]">{updateCommand(t)}</code>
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
      {!t.installed && t.venv_broken && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <p className="min-w-0 flex-[1_1_16rem] text-label">Its Python was removed. Repair builds its Python environment again.</p>
          {what && (
            <Button variant="secondary" size="sm" onClick={() => onInstall(t)} disabled={busy}>
              <Download aria-hidden="true" />
              Repair
            </Button>
          )}
        </div>
      )}
      {!t.installed && !t.venv_broken && cmd && (
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <p className="min-w-0 flex-[1_1_16rem] text-label">
            {t.hint.command ? "Install: " : "Get it: "}
            <code className="[overflow-wrap:anywhere]">{cmd}</code>
          </p>
          {what && (
            <Button variant="secondary" size="sm" onClick={() => onInstall(t)} disabled={busy}>
              <Download aria-hidden="true" />
              {what === "java" ? "Install Java" : "Install"}
            </Button>
          )}
        </div>
      )}
      {!t.installed && !t.venv_broken && !cmd && <p className="text-label text-mute">Install it with your system's package manager, then press Check again.</p>}
      {mine && install.state === "running" && (
        <p role="status" className="text-label text-mute">
          {t.hint.method === "download" ? "Downloading and checking. This can take a few minutes." : "Installing. Windows may ask for permission; this can take a few minutes."}
        </p>
      )}
      {mine && install.state === "failed" && (
        <div role="alert" className="text-label">
          <p className="font-bold text-paper">The install did not finish.</p>
          {install.output && <pre className="mt-1 whitespace-pre-wrap text-mute [overflow-wrap:anywhere]">{install.output}</pre>}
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
              <DialogDescription className="mt-1">
                {tool.hint.method === "pip"
                  ? "This makes a Python environment for this tool inside the Security Agent folder and installs the tool there with pip, using Python 3.10 to 3.13 from this computer. Nothing else on this computer changes."
                  : tool.hint.method === "download"
                    ? "This downloads one release file from the tool's GitHub page, checks it against the SHA-256 fingerprint Security Agent ships with, and saves only the program inside the Security Agent folder. A file that does not match is deleted. No admin rights; nothing else on this computer changes."
                    : "This installs software on this computer. It accepts the package's license agreement for you, Windows may ask for permission, and the installer may change your PATH."}
              </DialogDescription>
            </div>
            <div className="px-5 pb-4">
              <p className="text-label text-mute">
                {tool.hint.method === "pip" ? "Security Agent will run these commands (python is the one it finds):" : tool.hint.method === "download" ? "Security Agent will do exactly this:" : "Security Agent will run exactly this command:"}
              </p>
              <code className="mt-1 block rounded-md border border-line bg-panel px-3 py-2 text-label [overflow-wrap:anywhere]">{tool.hint.command}</code>
              {error && (
                <p role="alert" className="mt-3 font-bold text-paper">
                  {error}
                </p>
              )}
            </div>
            <div className="flex justify-end gap-2 border-t border-line px-5 py-4">
              <Button variant="secondary" onClick={onCancel} disabled={starting}>
                Cancel
              </Button>
              <Button onClick={onConfirm} disabled={starting}>
                {starting ? "Starting" : "Install"}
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
          <DialogDescription className="mt-1">
            They install one after another, because Windows can run only one installer at a time. A tool that fails does not stop the rest. Package installs accept the license agreement for you and Windows may ask for permission for each. Python tools go into their own environment, downloaded tools are checked against a fixed SHA-256, and both stay inside the Security Agent folder.
          </DialogDescription>
        </div>
        <ul className="grid max-h-64 gap-2 overflow-y-auto px-5 pb-4">
          {tools.map((t) => (
            <li key={t.name} className="grid gap-0.5">
              <span className="font-bold">{t.hint.target === "java" ? "Java" : t.title || t.name}</span>
              <code className="text-label text-mute [overflow-wrap:anywhere]">{t.hint.command}</code>
            </li>
          ))}
          {error && (
            <li role="alert" className="font-bold text-paper">
              {error}
            </li>
          )}
        </ul>
        <div className="flex justify-end gap-2 border-t border-line px-5 py-4">
          <Button variant="secondary" onClick={onCancel} disabled={starting}>
            Cancel
          </Button>
          <Button onClick={onConfirm} disabled={starting}>
            {starting ? "Starting" : `Install ${tools.length} tools`}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}

export default function Tools() {
  const { tools, error, refresh } = useTools()
  const [install, setInstall] = useState<InstallState>({ state: "idle" })
  const [confirm, setConfirm] = useState<ToolInfo | null>(null)
  const [removing, setRemoving] = useState<ToolInfo | null>(null)
  const [picked, setPicked] = useState<Set<string>>(new Set()) // targets ticked for one batch install
  const [confirmMany, setConfirmMany] = useState(false)
  const [withOptIn, setWithOptIn] = useState(false) // "Select all missing" also takes the opt-in (active) tools
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState("")
  const [note, setNote] = useState("")
  const [latest, setLatest] = useState<Record<string, LatestRow>>({})
  const [checking, setChecking] = useState(false)
  const [latestError, setLatestError] = useState("")
  const [dismissed, setDismissed] = useState(false) // the finished install's summary was closed
  const [showQueue, setShowQueue] = useState<boolean | null>(null) // null: open only when something failed
  const [collapsed, setCollapsed] = useState<Set<string>>(loadCollapsed)
  const toggleSection = (key: string) =>
    setCollapsed((c) => {
      const next = new Set(c)
      if (!next.delete(key)) next.add(key)
      try {
        localStorage.setItem(COLLAPSED_KEY, JSON.stringify([...next]))
      } catch {
        // private window or blocked storage: the fold still works until the screen is left
      }
      return next
    })
  const fresh = () => {
    setDismissed(false)
    setShowQueue(null)
  }
  const refreshRef = useRef(refresh)
  refreshRef.current = refresh

  // pick up an install that is already running (this screen may have been left and reopened)
  useEffect(() => {
    getInstall().then(setInstall, () => undefined)
  }, [])

  // while one runs, ask how it is going; when it ends, look at the tools again
  useEffect(() => {
    if (install.state !== "running") return
    const id = window.setInterval(() => {
      getInstall().then(
        (s) => {
          setInstall(s)
          if (s.state === "done") {
            setNote("Finished. If a tool still shows Missing, close and reopen Security Agent: Windows may not have updated the search path yet.")
            refreshRef.current()
          }
          if (s.state !== "running") {
            // an updated tool no longer has an update waiting; press Check for updates to confirm
            const done = new Set([...(s.queue ?? []).filter((q) => q.state === "done").map((q) => q.tool), ...(s.state === "done" && s.tool ? [s.tool] : [])])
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
      setWithOptIn(false) // picks are gone, so the box must not stay ticked: the next tick then selects again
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
    setNote(`${t.title || t.name} removed. ${data.length > 0 ? "Its data folders were deleted too. " : ""}${extra ? `${extra}. ` : ""}Your scan history is untouched. Install it again from this screen any time.`)
    setLatest((l) => Object.fromEntries(Object.entries(l).filter(([name]) => name !== t.name)))
    refreshRef.current()
  }

  if (error)
    return (
      <Page title="Tools" lead={LEAD}>
        <Empty title="Tool status could not be loaded" kind="problem">
          {error}{" "}
          <button type="button" onClick={refresh} className="font-semibold text-paper underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (!tools)
    return (
      <Page title="Tools" lead={LEAD}>
        <Empty title="Checking tools" kind="busy">Each installed tool is asked for its version; this takes a few seconds.</Empty>
      </Page>
    )
  const missing = tools.filter((t) => t.in_scan && !t.installed).length
  const installable = tools.filter((t) => !t.installed && target(t) !== "")
  const chosen = installable.filter((t) => picked.has(target(t)))
  const nameOf = (x: string) => tools.find((t) => target(t) === x || t.name === x)?.title || x
  const updatable = tools.filter((t) => t.installed && latest[t.name] && ((appUpdates(t) && latest[t.name].outdated === true) || latest[t.name].pinned_newer === true)) // only what the server runs
  const outdatedByHand = tools.filter((t) => t.installed && latest[t.name]?.outdated === true && !updatable.includes(t)).length
  const finished = !!install.queue && install.state !== "running"
  const done = installProgress(install)
  const queueOpen = showQueue ?? done.failed > 0
  const sections = [
    ...GROUPS.map((g) => ({ key: g.phase as string, title: g.title, rows: tools.filter((t) => t.in_scan && t.phase === g.phase) })),
    { key: "other", title: "Other tools", rows: tools.filter((t) => !t.in_scan) },
  ].filter((g) => g.rows.length > 0)
  return (
    <Page title="Tools" lead={LEAD}>
      <div className="grid gap-6">
        <div className="flex flex-wrap items-center gap-3">
          <p className="text-label tabular-nums" aria-live="polite">
            {missing ? <span className="font-bold text-paper">{missing} scan tools missing</span> : "All scan tools installed"}
          </p>
          {installable.length > 1 && (
            <>
              <Button variant="secondary" size="sm" onClick={() => setPicked(new Set(installable.filter((t) => withOptIn || !t.opt_in).map(target)))} disabled={install.state === "running"}>
                Select all missing ({installable.filter((t) => withOptIn || !t.opt_in).length} of {installable.length})
              </Button>
              {installable.some((t) => t.opt_in) && (
                <label className="flex items-center gap-2 text-label">
                  <Checkbox
                    checked={withOptIn}
                    disabled={install.state === "running"}
                    onChange={() => {
                      // acts at once: ticking selects every missing tool, opt-in ones included (VM test: ticking only the
                      // opt-in ones looked like nothing happened); unticking drops the opt-in ones and keeps the other picks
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
          {missing > 0 && (
            <Link to="/setup" className="text-label font-semibold underline">
              Set-up page
            </Link>
          )}
          <Button variant="secondary" size="sm" onClick={checkUpdates} disabled={checking} className="ml-auto">
            <Download aria-hidden="true" />
            {checking ? "Checking" : "Check for updates"}
          </Button>
          <Button variant="secondary" size="sm" onClick={refresh}>
            <RefreshCw aria-hidden="true" />
            Check again
          </Button>
        </div>
        <p className="max-w-[65ch] text-label text-mute">
          Check for updates asks api.github.com and pypi.org for each tool's latest release. It sends only the tool's public name, nothing about you or this computer. Nothing is updated until you press Update, which runs the command shown, and not during a scan.
        </p>
        {updatable.length > 1 && (
          <div>
            <Button size="sm" onClick={() => update(updatable.map((t) => t.name))} disabled={install.state === "running"}>
              <Download aria-hidden="true" />
              Update {updatable.length} tools
            </Button>
          </div>
        )}
        {outdatedByHand > 0 && (
          <p className="max-w-[65ch] text-label text-mute">
            {outdatedByHand} more {outdatedByHand === 1 ? "tool has" : "tools have"} a newer release this app does not update: a copy you installed yourself, or a download pinned to the app's version. Update those by hand or with a new app version.
          </p>
        )}
        {latestError && (
          <p role="alert" className="text-label font-bold text-paper">
            {latestError}
          </p>
        )}
        {install.state === "running" && <InstallProgress state={install} titles={nameOf} />}
        {finished && !dismissed && (
          // a finished batch folds to one line (VM test: the long done list pushed the tools down); open when one failed
          <div className="flex flex-wrap items-center gap-3">
            <p className="text-label font-bold tabular-nums" role="status">
              Last install: {done.finished - done.failed} of {done.total} installed
              {done.failed ? `, ${done.failed} did not finish` : ""}
            </p>
            <Button variant="secondary" size="sm" aria-expanded={queueOpen} onClick={() => setShowQueue(!queueOpen)}>
              {queueOpen ? "Hide details" : "Show details"}
            </Button>
            <Button variant="secondary" size="sm" onClick={() => {
                setDismissed(true)
                setNote("")
              }}
            >
              Dismiss
            </Button>
          </div>
        )}
        {install.queue && (install.state === "running" || (queueOpen && !dismissed)) && (
          <ul className="sheet" aria-live="polite" aria-label="Install and update progress">
            {install.queue.map((q) => (
              <li key={q.tool} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
                <div className="flex flex-wrap items-baseline gap-3">
                  <span className="font-bold">{tools.find((t) => t.name === q.tool)?.title || q.tool}</span>
                  <Tag tone={q.state === "done" ? "safe" : q.state === "failed" ? "warn" : q.state === "running" ? "caution" : "plain"}>
                    {{ waiting: "Waiting", running: "Working", done: "Done", failed: "Did not finish" }[q.state]}
                  </Tag>
                </div>
                {q.note && q.state === "done" && <p className="text-label text-mute">{q.note}</p>}
                {q.output && q.state === "failed" && <pre className="whitespace-pre-wrap text-label text-mute [overflow-wrap:anywhere]">{q.output}</pre>}
              </li>
            ))}
          </ul>
        )}
        {note && (
          <p role="status" className="max-w-[65ch] text-label text-mute">
            {note}
          </p>
        )}
        <div className="grid items-start gap-6 xl:grid-cols-2">
          <DatabaseSection />
          <ExploitDataSection />
        </div>
        <div className="grid items-start gap-6 xl:grid-cols-2">
        {sections.map((g) => {
          const open = !collapsed.has(g.key)
          return (
            <section key={g.key} aria-label={g.title} className="grid gap-2">
              <h2 className="caps">
                <button type="button" className="flex items-center gap-2 rounded-sm" aria-expanded={open} aria-controls={`tools-${g.key}`} onClick={() => toggleSection(g.key)}>
                  <ChevronRight aria-hidden="true" className={`size-4 transition-transform motion-reduce:transition-none ${open ? "rotate-90" : ""}`} />
                  {g.title}
                  <span className="font-normal normal-case tracking-normal text-mute tabular-nums">
                    {g.rows.filter((t) => t.installed).length} of {g.rows.length} installed
                  </span>
                </button>
              </h2>
              {open && (
                <ul id={`tools-${g.key}`} className="sheet">
                  {g.rows.map((t) => (
                    <ToolRow key={t.name} t={t} install={install} busy={install.state === "running"} onInstall={ask} onUpdate={(x) => update([x.name])} onRemove={setRemoving} latest={latest[t.name]} picked={picked.has(target(t))} onPick={pick} />
                  ))}
                </ul>
              )}
            </section>
          )
        })}
        </div>
      </div>
      <ConfirmInstall tool={confirm} starting={starting} error={startError} onCancel={() => setConfirm(null)} onConfirm={begin} />
      <ConfirmRemove tool={removing} onCancel={() => setRemoving(null)} onDone={removed} />
      <ConfirmInstallMany tools={confirmMany ? chosen : []} starting={starting} error={startError} onCancel={() => setConfirmMany(false)} onConfirm={beginMany} />
    </Page>
  )
}
