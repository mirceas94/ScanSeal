import { Download, RefreshCw } from "lucide-react"
import { useEffect, useMemo, useRef, useState } from "react"
import { Link, useNavigate } from "react-router-dom"
import { InstallProgress } from "@/components/InstallProgress"
import { Tag } from "@/components/Tag"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { ApiError } from "@/lib/api"
import { type InstallState, type QueueItem, getInstall, startInstallMany } from "@/lib/install"
import { defaultPicks, planSetup, skipSetup } from "@/lib/setup"
import { useTools } from "@/lib/tools"
import { Empty, Page } from "@/pages/Placeholder"

const LEAD = "Install missing scanners locally. Nothing downloads or installs until you press Install."

const QUEUE_TAG: Record<QueueItem["state"], { tone: "plain" | "accent" | "warn" | "safe"; word: string }> = {
  waiting: { tone: "plain", word: "Waiting" },
  running: { tone: "accent", word: "Installing" },
  done: { tone: "safe", word: "Installed" },
  failed: { tone: "warn", word: "Failed" },
}

export default function Setup() {
  const { tools, error, refresh } = useTools()
  const navigate = useNavigate()
  const plan = useMemo(() => (tools ? planSetup(tools) : null), [tools])
  const [picks, setPicks] = useState<Set<string> | null>(null)
  const [install, setInstall] = useState<InstallState>({ state: "idle" })
  const [titles, setTitles] = useState<Record<string, string>>({})
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState("")
  const refreshRef = useRef(refresh)
  refreshRef.current = refresh

  useEffect(() => {
    getInstall().then((s) => s.state === "running" && setInstall(s), () => undefined)
  }, [])

  useEffect(() => {
    if (install.state !== "running") return
    const id = window.setInterval(() => {
      getInstall().then(
        (s) => {
          setInstall(s)
          if (s.state !== "running") refreshRef.current()
        },
        () => undefined,
      )
    }, 2000)
    return () => window.clearInterval(id)
  }, [install.state])

  if (error)
    return (
      <Page title="Set up" lead={LEAD}>
        <Empty title="Tool status could not be loaded" kind="problem">
          {error}{" "}
          <button type="button" onClick={refresh} className="font-semibold text-primary-ink underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (!tools || !plan)
    return (
      <Page title="Set up" lead={LEAD}>
        <Empty title="Checking tools" kind="busy">Probing each installed tool for its version…</Empty>
      </Page>
    )

  const chosen = picks ?? new Set(defaultPicks(plan))
  const toggle = (target: string) => {
    const next = new Set(chosen)
    if (!next.delete(target)) next.add(target)
    setPicks(next)
  }
  const begin = async () => {
    setStarting(true)
    setStartError("")
    try {
      setTitles(Object.fromEntries(plan.install.map((i) => [i.target, i.title])))
      setInstall(await startInstallMany(plan.install.filter((i) => chosen.has(i.target)).map((i) => i.target)))
    } catch (e) {
      if (e instanceof ApiError && e.status === 409 && /still installing/.test(e.message)) {
        getInstall().then(setInstall, () => undefined)
      } else setStartError((e as Error).message)
    } finally {
      setStarting(false)
    }
  }
  const leave = () => {
    skipSetup()
    navigate("/new")
  }

  const running = install.state === "running"
  const queue = install.queue
  const ended = !!queue && !running
  const chosenCount = plan.install.filter((i) => chosen.has(i.target)).length

  return (
    <Page title="Set up" lead={LEAD}>
      <div className="grid max-w-4xl gap-6">
        {queue ? (
          <section aria-label="Install progress" className="grid gap-3">
            <h2 className="text-title font-bold text-paper">{running ? "Installing" : install.state === "done" ? "Done" : "Finished with problems"}</h2>
            <InstallProgress state={install} titles={(t) => titles[t] ?? t} />
            <ul className="sheet overflow-hidden" aria-live="polite">
              {queue.map((q) => (
                <li key={q.tool} className="grid gap-1.5 border-b border-line px-4 py-3 last:border-b-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-bold text-paper">{titles[q.tool] ?? q.tool}</span>
                    <Tag tone={QUEUE_TAG[q.state].tone}>{QUEUE_TAG[q.state].word}</Tag>
                  </div>
                  {q.state === "failed" && q.output && <pre className="well whitespace-pre-wrap p-2.5 text-label text-mute [overflow-wrap:anywhere]">{q.output}</pre>}
                </li>
              ))}
            </ul>
            {running && <p role="status" className="max-w-[65ch] text-label text-mute">Windows may ask for permission for each tool. This can take several minutes.</p>}
            {ended && (
              <p role="status" className="max-w-[65ch] text-label text-mute">
                If a tool still shows as missing, restart Security Agent so Windows picks up the updated PATH. Failed tools can be retried from Tools.
              </p>
            )}
          </section>
        ) : plan.install.length > 0 ? (
          <section aria-label="Tools to install" className="grid gap-3">
            <h2 className="caps">Missing tools</h2>
            <ul className="sheet overflow-hidden">
              {plan.install.map((i) => (
                <li key={i.target} className="border-b border-line px-4 py-3.5 transition-colors last:border-b-0 hover:bg-surface/40">
                  <label className="flex cursor-pointer items-start gap-3">
                    <Checkbox checked={chosen.has(i.target)} onChange={() => toggle(i.target)} className="mt-1" />
                    <span className="grid min-w-0 gap-1">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-bold text-paper">{i.title}</span>
                        {i.optIn && <Tag>Opt-in</Tag>}
                      </span>
                      {i.purpose && <span className="max-w-[65ch] text-label text-mute">{i.purpose}</span>}
                      <code className="well mt-0.5 block px-2.5 py-1 text-label text-primary-ink [overflow-wrap:anywhere]">{i.command}</code>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
            <p className="max-w-[65ch] text-label text-mute">
              Pressing Install runs the commands above sequentially. Package installs accept license agreements and Windows may prompt for permission. Python tools install into isolated environments inside the Security Agent folder.
            </p>
            {startError && (
              <p role="alert" className="font-semibold text-danger-ink">
                {startError}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button onClick={begin} disabled={starting || chosenCount === 0}>
                <Download aria-hidden="true" />
                {starting ? "Starting…" : `Install ${chosenCount} ${chosenCount === 1 ? "tool" : "tools"}`}
              </Button>
            </div>
          </section>
        ) : (
          <Empty title={plan.manual.length ? "Nothing more to install with one click" : "All scan tools are installed"}>
            {plan.manual.length ? "The tools below require a manual download or command. Scans skip them until installed." : "You are ready to run your first scan."}
          </Empty>
        )}

        {plan.manual.length > 0 && !running && (
          <section aria-label="Install by hand" className="grid gap-2.5">
            <h2 className="caps">Install manually</h2>
            <ul className="sheet overflow-hidden">
              {plan.manual.map((t) => (
                <li key={t.name} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
                  <span className="font-bold text-paper">{t.title || t.name}</span>
                  {t.hint.command || t.hint.url ? (
                    <code className="well px-2.5 py-1 text-label text-primary-ink [overflow-wrap:anywhere]">{t.hint.command || t.hint.url}</code>
                  ) : (
                    <span className="text-label text-mute">Install with your system package manager.</span>
                  )}
                </li>
              ))}
            </ul>
          </section>
        )}

        <div className="flex flex-wrap items-center gap-3 border-t border-line pt-4">
          {!running && (
            <Button variant="secondary" size="sm" onClick={refresh}>
              <RefreshCw aria-hidden="true" />
              Check again
            </Button>
          )}
          <Button variant="ghost" size="sm" onClick={leave} disabled={running}>
            {ended || plan.install.length + plan.manual.length === 0 ? "Continue" : "Skip for now"}
          </Button>
          <Link to="/tools" className="text-label font-semibold text-primary-ink underline">
            All tools
          </Link>
        </div>
      </div>
    </Page>
  )
}
