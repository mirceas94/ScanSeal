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

const LEAD = "Install the scanners this computer is missing. Nothing is installed until you press the button."

const QUEUE_TAG: Record<QueueItem["state"], { tone: "plain" | "caution" | "warn" | "safe"; word: string }> = {
  waiting: { tone: "plain", word: "Waiting" },
  running: { tone: "caution", word: "Installing" },
  done: { tone: "safe", word: "Installed" },
  failed: { tone: "warn", word: "Failed" },
}

export default function Setup() {
  const { tools, error, refresh } = useTools()
  const navigate = useNavigate()
  const plan = useMemo(() => (tools ? planSetup(tools) : null), [tools])
  const [picks, setPicks] = useState<Set<string> | null>(null) // null = the defaults, until the user changes one
  const [install, setInstall] = useState<InstallState>({ state: "idle" })
  const [titles, setTitles] = useState<Record<string, string>>({}) // target -> name, kept because installed tools leave the plan
  const [starting, setStarting] = useState(false)
  const [startError, setStartError] = useState("")
  const refreshRef = useRef(refresh)
  refreshRef.current = refresh

  // pick up a batch that is already running (this screen may have been left and reopened)
  useEffect(() => {
    getInstall().then((s) => s.state === "running" && setInstall(s), () => undefined)
  }, [])

  // while it runs ask how it is going; when it ends look at the tools again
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
          <button type="button" onClick={refresh} className="font-semibold text-paper underline">
            Try again
          </button>
        </Empty>
      </Page>
    )
  if (!tools || !plan)
    return (
      <Page title="Set up" lead={LEAD}>
        <Empty title="Checking tools" kind="busy">Each installed tool is asked for its version; this takes a few seconds.</Empty>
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
        getInstall().then(setInstall, () => undefined) // started on the Tools screen: show it instead of an error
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
      <div className="grid max-w-3xl gap-6 xl:max-w-5xl">
        {queue ? (
          <section aria-label="Install progress" className="grid gap-2">
            <h2 className="text-title font-bold">{running ? "Installing" : install.state === "done" ? "Done" : "Finished with problems"}</h2>
            <InstallProgress state={install} titles={(t) => titles[t] ?? t} />
            <ul className="sheet" aria-live="polite">
              {queue.map((q) => (
                <li key={q.tool} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
                  <div className="flex flex-wrap items-baseline gap-3">
                    <span className="font-bold">{titles[q.tool] ?? q.tool}</span>
                    <Tag tone={QUEUE_TAG[q.state].tone}>{QUEUE_TAG[q.state].word}</Tag>
                  </div>
                  {q.state === "failed" && q.output && <pre className="whitespace-pre-wrap text-label text-mute [overflow-wrap:anywhere]">{q.output}</pre>}
                </li>
              ))}
            </ul>
            {running && <p role="status" className="max-w-[65ch] text-label text-mute">Windows may ask for permission for each tool. This can take several minutes.</p>}
            {ended && (
              <p role="status" className="max-w-[65ch] text-label text-mute">
                If a tool still shows as missing, close and reopen Security Agent: Windows may not have updated the search path yet. A failed tool can be retried from the Tools screen.
              </p>
            )}
          </section>
        ) : plan.install.length > 0 ? (
          <section aria-label="Tools to install" className="grid gap-3">
            <h2 className="caps">Missing tools</h2>
            <ul className="sheet">
              {plan.install.map((i) => (
                <li key={i.target} className="border-b border-line px-4 py-3 last:border-b-0">
                  <label className="flex items-start gap-3">
                    <Checkbox checked={chosen.has(i.target)} onChange={() => toggle(i.target)} className="mt-1" />
                    <span className="grid min-w-0 gap-1">
                      <span className="flex flex-wrap items-baseline gap-x-3">
                        <span className="font-bold">{i.title}</span>
                        {i.optIn && <Tag>Opt-in</Tag>}
                      </span>
                      {i.purpose && <span className="max-w-[65ch] text-label text-mute">{i.purpose}</span>}
                      <code className="text-label [overflow-wrap:anywhere]">{i.command}</code>
                    </span>
                  </label>
                </li>
              ))}
            </ul>
            <p className="max-w-[65ch] text-label text-mute">
              Pressing Install runs the commands above, one after another. It accepts each package's license agreement for you, Windows may ask for permission, and an installer may change your PATH. A Python tool goes into its own Python environment inside the Security Agent folder.
            </p>
            {startError && (
              <p role="alert" className="font-bold text-paper">
                {startError}
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button onClick={begin} disabled={starting || chosenCount === 0}>
                <Download aria-hidden="true" />
                {starting ? "Starting" : `Install ${chosenCount} ${chosenCount === 1 ? "tool" : "tools"}`}
              </Button>
            </div>
          </section>
        ) : (
          <Empty title={plan.manual.length ? "Nothing more to install with one click" : "All scan tools are installed"}>
            {plan.manual.length ? "The tools below come as downloads or need a command of your own. The scan skips them until then." : "You are ready to scan."}
          </Empty>
        )}

        {plan.manual.length > 0 && !running && (
          <section aria-label="Install by hand" className="grid gap-2">
            <h2 className="caps">Install by hand</h2>
            <ul className="sheet">
              {plan.manual.map((t) => (
                <li key={t.name} className="grid gap-1 border-b border-line px-4 py-3 last:border-b-0">
                  <span className="font-bold">{t.title || t.name}</span>
                  {t.hint.command || t.hint.url ? (
                    <code className="text-label [overflow-wrap:anywhere]">{t.hint.command || t.hint.url}</code>
                  ) : (
                    <span className="text-label text-mute">Use your system's package manager.</span>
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
          <Link to="/tools" className="text-label font-semibold underline">
            All tools
          </Link>
        </div>
      </div>
    </Page>
  )
}
