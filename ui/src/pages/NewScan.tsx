import { ChevronRight } from "lucide-react"
import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from "react"
import { Link, useNavigate } from "react-router-dom"
import { ConsentDialog } from "@/components/ConsentDialog"
import { ProfileCards } from "@/components/ProfileCards"
import { Dotted } from "@/components/Tag"
import { ToolToggles, toolSummary } from "@/components/ToolToggles"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { api, ApiError } from "@/lib/api"
import { useConnection } from "@/lib/connection"
import { staleWarning } from "@/lib/databases"
import { getDatabases } from "@/lib/databasesApi"
import { useDesktopBridge } from "@/lib/desktop"
import { useScreenHeading } from "@/pages/Placeholder"
import { rememberScan } from "@/lib/live"
import {
  activeToolsOn, buildRequest, consentFor, emptyForm, hasUserinfo, hasWebTarget, repoError, targetError, timeEstimate, withProfile, withTool,
  type AuthMode, type AuthState, type ScanForm,
} from "@/lib/scan"
import { useProfiles, useTools } from "@/lib/tools"
import { cn } from "@/lib/utils"

const STORE = "sa-new-scan" // remembers target, folder and profile only: never credentials

function load(): ScanForm {
  const f = emptyForm()
  try {
    const s = JSON.parse(localStorage.getItem(STORE) ?? "{}")
    if (typeof s.target_url === "string") f.target_url = s.target_url
    if (typeof s.source_path === "string") f.source_path = s.source_path
    if (typeof s.repo_url === "string") f.repo_url = s.repo_url
    if (typeof s.profile === "string") f.profile = s.profile
  } catch {
    /* first run or blocked storage */
  }
  return f
}

/** One numbered box of the order form: small-caps number, then the title. */
function Section({ no, title, hint, first, children }: { no: number; title: string; hint?: string; first?: boolean; children: ReactNode }) {
  return (
    <section className={cn("sheet p-5", !first && "mt-4")}>
      <p className="caps">Part {no}</p>
      <h2 className="text-title font-bold">{title}</h2>
      {hint && <p className="mt-0.5 max-w-[65ch] text-mute">{hint}</p>}
      <div className="mt-4">{children}</div>
    </section>
  )
}

function Fold({ no, title, summary, children }: { no: number; title: string; summary?: string; children: ReactNode }) {
  return (
    <details className="group sheet mt-4 p-5">
      <summary className="grid cursor-pointer list-none gap-0.5 rounded-sm">
        <span className="caps">Part {no}</span>
        <span className="flex items-center gap-2">
          <ChevronRight className="size-5 shrink-0 transition-transform group-open:rotate-90" aria-hidden="true" />
          <h2 className="text-title font-bold">{title}</h2>
          {summary && <span className="text-mute">{summary}</span>}
        </span>
      </summary>
      <div className="mt-4">{children}</div>
    </details>
  )
}

const MODES: { id: AuthMode; label: string }[] = [
  { id: "none", label: "None" },
  { id: "header", label: "Header" },
  { id: "form", label: "Login form" },
]

export default function NewScan() {
  const h1 = useScreenHeading("New scan")
  const desktop = useDesktopBridge()
  const nav = useNavigate()
  const { running } = useConnection()
  const { profiles, error: profileError } = useProfiles()
  const { tools, error: toolsError, refresh } = useTools()
  const [form, setForm] = useState<ScanForm>(load)
  const [consentOpen, setConsentOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<{ title: string; lines: string[] } | null>(null)

  // an old vulnerability database weakens a scan without any error, so say so before it starts
  const [staleNote, setStaleNote] = useState("")
  useEffect(() => {
    getDatabases().then((rows) => setStaleNote(staleWarning(rows)), () => undefined)
  }, [])

  // a remembered profile that no longer exists would skip consent and be refused by the server
  useEffect(() => {
    if (profiles?.length && !profiles.some((p) => p.id === form.profile)) {
      setForm((f) => ({ ...f, profile: (profiles.find((p) => p.id === "standard") ?? profiles[0]).id }))
    }
  }, [profiles, form.profile])

  const set = (patch: Partial<ScanForm>) => setForm((f) => ({ ...f, ...patch }))
  const setAuth = (patch: Partial<AuthState>) => setForm((f) => ({ ...f, auth: { ...f.auth, ...patch } }))

  useEffect(() => {
    try {
      const target_url = hasUserinfo(form.target_url) ? "" : form.target_url // never keep a typed credential
      localStorage.setItem(STORE, JSON.stringify({ target_url, source_path: form.source_path, repo_url: form.repo_url, profile: form.profile }))
    } catch {
      /* not persisted */
    }
  }, [form.target_url, form.source_path, form.repo_url, form.profile])

  const toolList = useMemo(() => tools ?? [], [tools])
  const consent = useMemo(() => consentFor(form, profiles ?? [], toolList), [form, profiles, toolList])
  const urlError = targetError(form.target_url)
  const repoMsg = repoError(form)
  const empty = !form.target_url.trim() && !form.source_path.trim() && !form.repo_url.trim()
  const loading = !profiles || (!tools && !toolsError)
  const web = hasWebTarget(form)
  const profile = profiles?.find((p) => p.id === form.profile)
  const canStart = !loading && !empty && !urlError && !repoMsg && !running && !busy

  async function start(authorized: boolean) {
    setBusy(true)
    setProblem(null)
    try {
      const job = await api<{ id: string }>("/api/scans", { method: "POST", body: JSON.stringify(buildRequest(form, authorized)) })
      rememberScan(job.id)
      nav("/scan")
    } catch (e) {
      const err = e as ApiError
      setConsentOpen(false)
      setProblem({
        title: err.status === 409 ? "A scan is already running" : "The scan was not started",
        lines: err.errors?.length ? err.errors.map((x) => `${x.field}: ${x.message}`) : [err.message || "The local API did not answer."],
      })
    } finally {
      setBusy(false)
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    if (!canStart) return
    if (consent.needed) setConsentOpen(true)
    else start(false)
  }

  const summary = tools ? toolSummary(tools, form) : null

  return (
    <form onSubmit={submit} className="mx-auto flex min-h-full w-full max-w-3xl flex-col px-4 pt-6 sm:px-7 sm:pt-7 xl:max-w-7xl">
      <h1 ref={h1} tabIndex={-1} className="text-verdict font-extrabold focus:outline-none">
        New scan
      </h1>
      <p className="mt-1 max-w-[65ch] text-mute">Choose what to scan, how hard, and which tools run. Nothing starts until you confirm.</p>

      <div className="mt-8 xl:grid xl:grid-cols-2 xl:items-start xl:gap-x-8">
        <div>
        <Section first no={1} title="Target" hint="Scan a running web app, a source folder or a GitHub repository. At least one is needed.">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Web app address" htmlFor="target" error={urlError} hint="For example http://127.0.0.1:8000">
              <Input id="target" value={form.target_url} onChange={(e) => set({ target_url: e.target.value })} placeholder="https://" inputMode="url" autoComplete="off" spellCheck={false} aria-invalid={!!urlError} aria-describedby="target-msg" />
            </Field>
            <Field label="Source folder" htmlFor="folder" hint="A folder on this computer, for code, dependency and secret checks.">
              <div className="flex gap-2">
                <Input id="folder" value={form.source_path} onChange={(e) => set({ source_path: e.target.value })} placeholder="C:\projects\my-app" autoComplete="off" spellCheck={false} aria-describedby="folder-msg" />
                {desktop?.pick_folder && (
                  <Button type="button" variant="secondary" onClick={async () => {
                    const dir = await desktop.pick_folder?.()
                    if (dir) set({ source_path: dir })
                  }}>
                    Browse…
                  </Button>
                )}
              </div>
            </Field>
            <div className="sm:col-span-2">
              <Field label="GitHub repository address" htmlFor="repo" error={repoMsg} hint="Public repositories only. The app downloads it from github.com (and asks api.github.com for its size), scans it, then deletes the copy. Needs Git.">
                <Input id="repo" value={form.repo_url} onChange={(e) => set({ repo_url: e.target.value })} placeholder="https://github.com/owner/repository" inputMode="url" autoComplete="off" spellCheck={false} aria-invalid={!!repoMsg} aria-describedby="repo-msg" />
              </Field>
              {form.repo_url.trim() && (
                <label className="mt-3 flex max-w-[65ch] items-start gap-3">
                  <Checkbox checked={form.shallow} onChange={(e) => set({ shallow: e.target.checked })} className="mt-1" />
                  <span>
                    <span className="font-semibold">Latest commit only</span>
                    <span className="block text-mute">Faster, but skips the history, so a secret that was removed in an older commit is not found.</span>
                  </span>
                </label>
              )}
            </div>
          </div>
        </Section>

        <Section no={2} title="Profile" hint="Passive profiles only read. Active profiles also send attack traffic, so they ask for confirmation.">
          {profiles ? (
            <ProfileCards profiles={profiles} value={form.profile} onChange={(id) => setForm((f) => withProfile(f, id, toolList))} />
          ) : (
            <p className="text-mute">{profileError ? `Profiles could not be loaded: ${profileError}` : "Loading profiles"}</p>
          )}
        </Section>
        </div>

        <div className="xl:[&>:first-child]:mt-0">
        {staleNote && (
          <p role="status" className="sheet mt-4 max-w-[65ch] p-4 text-label font-bold text-paper">
            {staleNote}{" "}
            <Link to="/tools" className="underline">
              Refresh on the Tools screen
            </Link>
          </p>
        )}

        <Fold
          no={3}
          title="Tools"
          summary={summary ? `${summary.on} of ${summary.total} on${summary.missing ? ` · ${summary.missing} not installed` : ""}` : undefined}
        >
          {(form.source_path.trim() || form.repo_url.trim()) && (
            <label className="mb-4 flex max-w-[65ch] items-start gap-3">
              <Checkbox checked={form.licenses} onChange={(e) => set({ licenses: e.target.checked })} className="mt-1" />
              <span>
                <span className="font-semibold">License notes</span>
                <span className="block text-mute">Lists copyleft and unknown licenses of dependencies, as a compliance note (Low or Info), not a vulnerability. Uses Trivy. Off by default.</span>
              </span>
            </label>
          )}
          {tools ? (
            <ToolToggles tools={tools} form={form} onToggle={(t, on) => setForm((f) => withTool(f, t, on))} />
          ) : toolsError ? (
            <p className="text-mute">
              Tool status is unavailable ({toolsError}). The profile defaults apply.{" "}
              <button type="button" onClick={refresh} className="font-semibold text-paper underline">
                Try again
              </button>
            </p>
          ) : (
            <p className="text-mute">Checking which tools are installed</p>
          )}
        </Fold>

        <Fold no={4} title="Advanced" summary="API definition, GraphQL, login">
          {!web ? (
            <p className="text-mute">These options apply to a web app. Add a web app address first.</p>
          ) : (
            <div className="flex flex-col gap-5">
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="API definition (OpenAPI)" htmlFor="spec" hint="An address on the same host, or a .json / .yaml file on this computer.">
                  <Input id="spec" value={form.api_spec} onChange={(e) => set({ api_spec: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="spec-msg" />
                </Field>
                <Field label="GraphQL endpoint" htmlFor="gql" hint="On the same host. ZAP reads its schema by introspection.">
                  <Input id="gql" value={form.graphql_url} onChange={(e) => set({ graphql_url: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="gql-msg" />
                </Field>
              </div>

              <div role="radiogroup" aria-label="Login for the scan" className="flex flex-wrap items-center gap-2">
                <span className="mr-2 font-semibold">Scan while logged in</span>
                {MODES.map((m) => (
                  <label
                    key={m.id}
                    className={`cursor-pointer rounded-md border px-3 py-1.5 font-semibold has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-focus ${form.auth.mode === m.id ? "border-paper bg-paper text-ground" : "border-line text-mute hover:border-mute"}`}
                  >
                    <input type="radio" name="auth-mode" value={m.id} checked={form.auth.mode === m.id} onChange={() => setAuth({ mode: m.id })} className="sr-only" />
                    {m.label}
                  </label>
                ))}
              </div>

              {form.auth.mode === "header" && (
                <Field label="Header" htmlFor="auth-header" hint="Sent only to this app's own address. Never stored, logged or shown in reports.">
                  <Input id="auth-header" type="password" value={form.auth.header} onChange={(e) => setAuth({ header: e.target.value })} placeholder="Authorization: Bearer …" autoComplete="off" spellCheck={false} aria-describedby="auth-header-msg" />
                </Field>
              )}

              {form.auth.mode === "form" && (
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label="Login address" htmlFor="auth-url" hint="Where the login form is submitted.">
                    <Input id="auth-url" value={form.auth.login_url} onChange={(e) => setAuth({ login_url: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-url-msg" />
                  </Field>
                  <div />
                  <Field label="Username" htmlFor="auth-user">
                    <Input id="auth-user" value={form.auth.username} onChange={(e) => setAuth({ username: e.target.value })} autoComplete="off" spellCheck={false} />
                  </Field>
                  <Field label="Password" htmlFor="auth-pass" hint="Sent only to this app. Never stored, logged or shown in reports.">
                    <Input id="auth-pass" type="password" value={form.auth.password} onChange={(e) => setAuth({ password: e.target.value })} autoComplete="off" aria-describedby="auth-pass-msg" />
                  </Field>
                  <Field label="Username field name" htmlFor="auth-ufield">
                    <Input id="auth-ufield" value={form.auth.username_field} onChange={(e) => setAuth({ username_field: e.target.value })} autoComplete="off" spellCheck={false} />
                  </Field>
                  <Field label="Password field name" htmlFor="auth-pfield">
                    <Input id="auth-pfield" value={form.auth.password_field} onChange={(e) => setAuth({ password_field: e.target.value })} autoComplete="off" spellCheck={false} />
                  </Field>
                </div>
              )}

              {form.auth.mode !== "none" && (
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field
                    label={form.auth.mode === "form" ? "Logged-in text (required)" : "Logged-in text (recommended)"}
                    htmlFor="auth-in"
                    hint="Text or pattern that only appears when logged in, such as Sign out. The scan checks it, so a failed login is reported instead of passing as a clean scan."
                  >
                    <Input id="auth-in" value={form.auth.logged_in_regex} onChange={(e) => setAuth({ logged_in_regex: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-in-msg" />
                  </Field>
                  <Field label="Page that shows it" htmlFor="auth-check" hint="Optional. Defaults to the web app address.">
                    <Input id="auth-check" value={form.auth.check_url} onChange={(e) => setAuth({ check_url: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-check-msg" />
                  </Field>
                  <Field label="Logged-out pattern" htmlFor="auth-out" hint="Optional. How a lost session looks. Defaults to a redirect to the login page.">
                    <Input id="auth-out" value={form.auth.logged_out_regex} onChange={(e) => setAuth({ logged_out_regex: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-out-msg" />
                  </Field>
                </div>
              )}
            </div>
          )}
        </Fold>
        </div>
      </div>

      <div className="sticky bottom-0 mt-auto bg-ground pb-5 pt-8">
        {problem && (
          <div role="alert" className="mb-4 rounded-lg border border-danger-ink bg-panel px-4 py-3">
            <p className="font-bold text-danger-ink">{problem.title}</p>
            <ul className="mt-1">
              {problem.lines.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 border-t border-line pt-4">
          <p className="min-w-0 flex-[1_1_14rem] text-mute">
            {running ? (
              <>
                A scan is already running. <Link to="/scan" className="font-semibold text-paper underline">Open Scan</Link>
              </>
            ) : loading ? (
              "Checking tools and profiles"
            ) : empty ? (
              "Enter a web app address or a source folder."
            ) : (
              <Dotted
                items={[
                  <span key="p" className="font-semibold capitalize text-paper">{form.profile}</span>,
                  profile ? timeEstimate(profile.label) : "",
                  consent.active ? "sends attack traffic" : "passive",
                  tools && consent.active ? `${activeToolsOn(form, tools).length} active tools` : "",
                ]}
              />
            )}
          </p>
          <Button type="submit" disabled={!canStart}>
            {consent.needed ? "Review and start" : "Start scan"}
          </Button>
        </div>
      </div>

      <ConsentDialog open={consentOpen} onOpenChange={setConsentOpen} consent={consent} activeTools={activeToolsOn(form, toolList)} busy={busy} onConfirm={start} />
    </form>
  )
}
