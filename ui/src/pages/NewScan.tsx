import { AlertTriangle, Bookmark, Check, ChevronRight, Copy, Download, FileCode2, FolderOpen, GitBranch, Globe, Play, Save, Shield, ShieldAlert, Trash2, X } from "lucide-react"
import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react"
import { Link, useNavigate } from "react-router-dom"
import { ConsentDialog } from "@/components/ConsentDialog"
import { ProfileCards } from "@/components/ProfileCards"
import { Dotted, Tag } from "@/components/Tag"
import { TargetInput } from "@/components/TargetInput"
import { ToolToggles, toolSummary } from "@/components/ToolToggles"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { Field } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { api, ApiError, saveBlob } from "@/lib/api"
import { buildCliCommand, buildTomlConfig } from "@/lib/cliCommand"
import { useConnection } from "@/lib/connection"
import { staleWarning } from "@/lib/databases"
import { getDatabases } from "@/lib/databasesApi"
import { useDesktopBridge } from "@/lib/desktop"
import { rememberScan } from "@/lib/live"
import { getDefaultLicenses, getDefaultProfile } from "@/lib/prefs"
import {
  dismissTarget,
  extractHistoryTargets,
  loadHiddenTargets,
  loadRecentTargets,
  mergeTargetLists,
  rememberTarget,
  type HistoryLikeRow,
  type TargetBuckets,
  type TargetKind,
} from "@/lib/recentTargets"
import {
  activeToolsOn, applyProject, applyRepoConfig, buildRequest, consentFor, emptyForm, hasUserinfo, hasWebTarget, projectPayload, repoError, targetError, timeEstimate, withProfile, withTool,
  type AuthMode, type AuthState, type Project, type RepoConfigPreview, type ScanForm,
} from "@/lib/scan"
import { useProfiles, useTools } from "@/lib/tools"
import { cn } from "@/lib/utils"
import { useScreenHeading } from "@/pages/Placeholder"

const STORE = "sa-new-scan"

function load(): ScanForm {
  const f = emptyForm()
  f.profile = getDefaultProfile()
  f.licenses = getDefaultLicenses()
  try {
    const s = JSON.parse(localStorage.getItem(STORE) ?? "{}")
    if (typeof s.target_url === "string") f.target_url = s.target_url
    if (typeof s.source_path === "string") f.source_path = s.source_path
    if (typeof s.repo_url === "string") f.repo_url = s.repo_url
    // Source folder and GitHub repo are mutually exclusive; prevent stale localStorage from blocking submission
    if (f.source_path.trim() && f.repo_url.trim()) f.repo_url = ""
  } catch {
    /* first run or blocked storage */
  }
  return f
}

function Section({
  title,
  hint,
  right,
  className,
  bodyClassName,
  children,
}: {
  title: string
  hint?: string
  right?: ReactNode
  className?: string
  bodyClassName?: string
  children: ReactNode
}) {
  return (
    <section className={cn("sheet p-5", className)}>
      <div className="flex shrink-0 flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-title font-bold tracking-[-0.015em] text-paper">{title}</h2>
        {right}
      </div>
      {hint && <p className="mt-1 max-w-[65ch] shrink-0 text-label text-mute">{hint}</p>}
      <div className={cn("mt-4", bodyClassName)}>{children}</div>
    </section>
  )
}

function Fold({ title, summary, defaultOpen = false, children }: { title: string; summary?: string; defaultOpen?: boolean; children: ReactNode }) {
  return (
    <details open={defaultOpen} className="group sheet p-5">
      <summary className="flex cursor-pointer list-none items-center gap-2.5 rounded-sm">
        <ChevronRight className="size-4 shrink-0 text-mute transition-transform duration-150 group-open:rotate-90" aria-hidden="true" />
        <h2 className="text-title font-bold tracking-[-0.015em] text-paper">{title}</h2>
        {summary && <span className="ml-auto text-label text-mute tabular-nums">{summary}</span>}
      </summary>
      <div className="mt-4 border-t border-line pt-4">{children}</div>
    </details>
  )
}

const MODES: { id: AuthMode; label: string }[] = [
  { id: "none", label: "None" },
  { id: "header", label: "Header" },
  { id: "form", label: "Login form" },
]

type CodeMode = "folder" | "repo"

export default function NewScan() {
  const h1 = useScreenHeading("New scan")
  const desktop = useDesktopBridge()
  const nav = useNavigate()
  const { running } = useConnection()
  const { profiles, error: profileError } = useProfiles()
  const { tools, error: toolsError, refresh } = useTools()
  const [form, setForm] = useState<ScanForm>(load)
  const [codeMode, setCodeMode] = useState<CodeMode>(() => (form.repo_url.trim() && !form.source_path.trim() ? "repo" : "folder"))
  const savedFolder = useRef(form.source_path)
  const savedRepo = useRef(form.repo_url)
  const [consentOpen, setConsentOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState<{ title: string; lines: string[] } | null>(null)

  const [staleNote, setStaleNote] = useState("")
  const [recentTargets, setRecentTargets] = useState<TargetBuckets>(loadRecentTargets)
  const [hiddenTargets, setHiddenTargets] = useState<TargetBuckets>(loadHiddenTargets)
  const [historyTargets, setHistoryTargets] = useState<TargetBuckets>({ web: [], folder: [], repo: [] })
  const [repoCfg, setRepoCfg] = useState<RepoConfigPreview | null>(null)
  const [repoCfgApplied, setRepoCfgApplied] = useState(false)

  const [projects, setProjects] = useState<Project[] | null>(null)
  const [projectsError, setProjectsError] = useState("")
  const [projectsRev, setProjectsRev] = useState(0)
  const [presetNote, setPresetNote] = useState<{ ok: boolean; text: string } | null>(null)
  const [savePresetOpen, setSavePresetOpen] = useState(false)
  const [presetName, setPresetName] = useState("")
  const [presetBusy, setPresetBusy] = useState(false)
  const [presetError, setPresetError] = useState("")
  const [deletePresetOpen, setDeletePresetOpen] = useState(false)
  const [cliCopied, setCliCopied] = useState<"" | "yes" | "no">("")
  const [tomlNote, setTomlNote] = useState<{ ok: boolean; text: string } | null>(null)

  const selectedProject = useMemo(
    () => (form.project_id !== null && form.project_id !== undefined ? projects?.find((p) => p.id === form.project_id) ?? null : null),
    [projects, form.project_id],
  )

  useEffect(() => {
    let dead = false
    api<Project[]>("/api/projects").then(
      (rows) => {
        if (dead) return
        setProjects(Array.isArray(rows) ? rows : [])
        setProjectsError("")
      },
      (e: Error) => {
        if (dead) return
        setProjects([])
        setProjectsError(e.message || "The local API did not answer.")
      },
    )
    return () => {
      dead = true
    }
  }, [projectsRev])

  useEffect(() => {
    if (projects && form.project_id !== null && form.project_id !== undefined && !projects.some((p) => p.id === form.project_id)) {
      setForm((f) => ({ ...f, project_id: null }))
    }
  }, [projects, form.project_id])

  useEffect(() => {
    setRepoCfgApplied(false)
    const dir = codeMode === "folder" ? form.source_path.trim() : ""
    if (!dir) {
      setRepoCfg(null)
      return
    }
    let dead = false
    const timer = window.setTimeout(() => {
      api<RepoConfigPreview>("/api/config-preview", {
        method: "POST",
        body: JSON.stringify({ source_path: dir }),
      }).then(
        (res) => !dead && setRepoCfg(res.found ? res : null),
        () => !dead && setRepoCfg(null),
      )
    }, 300)
    return () => {
      dead = true
      window.clearTimeout(timer)
    }
  }, [codeMode, form.source_path])

  useEffect(() => {
    let dead = false
    getDatabases().then((rows) => !dead && setStaleNote(staleWarning(rows)), () => undefined)
    api<HistoryLikeRow[]>("/api/history?limit=200").then(
      (rows) => !dead && setHistoryTargets(extractHistoryTargets(rows)),
      () => undefined,
    )
    return () => {
      dead = true
    }
  }, [])

  const webSuggestions = useMemo(
    () => mergeTargetLists("web", recentTargets.web, historyTargets.web, hiddenTargets.web),
    [recentTargets.web, historyTargets.web, hiddenTargets.web],
  )
  const folderSuggestions = useMemo(
    () => mergeTargetLists("folder", recentTargets.folder, historyTargets.folder, hiddenTargets.folder),
    [recentTargets.folder, historyTargets.folder, hiddenTargets.folder],
  )
  const repoSuggestions = useMemo(
    () => mergeTargetLists("repo", recentTargets.repo, historyTargets.repo, hiddenTargets.repo),
    [recentTargets.repo, historyTargets.repo, hiddenTargets.repo],
  )

  function handleDismiss(kind: TargetKind, value: string) {
    const next = dismissTarget(kind, value)
    setRecentTargets(next.recent)
    setHiddenTargets(next.hidden)
  }

  useEffect(() => {
    if (profiles?.length && !profiles.some((p) => p.id === form.profile)) {
      setForm((f) => ({ ...f, profile: (profiles.find((p) => p.id === "standard") ?? profiles[0]).id }))
    }
  }, [profiles, form.profile])

  const set = (patch: Partial<ScanForm>) => {
    if ("licenses" in patch || "scope" in patch || "profile" in patch || "tools" in patch || "exclude_paths" in patch) {
      setRepoCfgApplied(false)
    }
    setForm((f) => ({ ...f, ...patch }))
  }
  const setAuth = (patch: Partial<AuthState>) => setForm((f) => ({ ...f, auth: { ...f.auth, ...patch } }))

  const switchCodeMode = (next: CodeMode) => {
    if (next === codeMode) return
    setCodeMode(next)
    // Source folder and GitHub repository are mutually exclusive; stash the inactive value so switching back restores it
    if (next === "folder") {
      savedRepo.current = form.repo_url
      set({ repo_url: "", source_path: savedFolder.current })
    } else {
      savedFolder.current = form.source_path
      set({ source_path: "", repo_url: savedRepo.current })
    }
  }

  useEffect(() => {
    try {
      const target_url = hasUserinfo(form.target_url) ? "" : form.target_url
      localStorage.setItem(STORE, JSON.stringify({ target_url, source_path: form.source_path, repo_url: form.repo_url }))
    } catch {
      /* not persisted */
    }
  }, [form.target_url, form.source_path, form.repo_url])

  const toolList = useMemo(() => tools ?? [], [tools])
  const consent = useMemo(() => consentFor(form, profiles ?? [], toolList), [form, profiles, toolList])
  const urlError = targetError(form.target_url)
  const repoMsg = repoError(form)
  const empty = !form.target_url.trim() && !form.source_path.trim() && !form.repo_url.trim()
  const loading = !profiles || (!tools && !toolsError)
  const web = hasWebTarget(form)
  const profile = profiles?.find((p) => p.id === form.profile)
  const canStart = !loading && !empty && !urlError && !repoMsg && !running && !busy

  function apiErrorText(e: unknown): string {
    const err = e as ApiError
    if (err?.errors?.length) return err.errors.map((x) => `${x.field}: ${x.message}`).join("; ")
    return e instanceof Error && e.message ? e.message : "The local API did not answer."
  }

  function reloadProjects() {
    setProjects(null)
    setProjectsError("")
    setProjectsRev((x) => x + 1)
  }

  function loadProject(p: Project) {
    const next = applyProject(form, p)
    savedFolder.current = next.source_path
    savedRepo.current = next.repo_url
    setCodeMode(next.repo_url.trim() && !next.source_path.trim() ? "repo" : "folder")
    setRepoCfgApplied(false)
    setProblem(null)
    setPresetNote(null)
    setForm(next)
  }

  function openSavePreset() {
    setPresetName("")
    setPresetError("")
    setPresetNote(null)
    setSavePresetOpen(true)
  }

  async function createPreset(e: FormEvent) {
    e.preventDefault()
    const name = presetName.trim()
    if (!name || presetBusy) return
    setPresetBusy(true)
    setPresetError("")
    setPresetNote(null)
    try {
      const saved = await api<Project>("/api/projects", { method: "POST", body: JSON.stringify(projectPayload(form, name)) })
      setForm((f) => ({ ...f, project_id: saved.id }))
      setSavePresetOpen(false)
      setPresetName("")
      setPresetNote({ ok: true, text: `Saved preset “${saved.name}”.` })
      setProjects((prev) => (prev ? [saved, ...prev.filter((p) => p.id !== saved.id)] : [saved]))
      setProjectsRev((x) => x + 1)
    } catch (err) {
      setPresetError(apiErrorText(err))
    } finally {
      setPresetBusy(false)
    }
  }

  async function updatePreset() {
    if (!selectedProject || presetBusy) return
    setPresetBusy(true)
    setPresetNote(null)
    try {
      const saved = await api<Project>(`/api/projects/${selectedProject.id}`, {
        method: "PUT",
        body: JSON.stringify(projectPayload(form, selectedProject.name)),
      })
      setForm((f) => ({ ...f, project_id: saved.id }))
      setPresetNote({ ok: true, text: `Updated preset “${saved.name}”.` })
      setProjects((prev) => (prev ? prev.map((p) => (p.id === saved.id ? saved : p)) : prev))
      setProjectsRev((x) => x + 1)
    } catch (err) {
      setPresetNote({ ok: false, text: `Not updated: ${apiErrorText(err)}` })
    } finally {
      setPresetBusy(false)
    }
  }

  async function deletePreset() {
    if (!selectedProject || presetBusy) return
    const { id, name } = selectedProject
    setPresetBusy(true)
    setPresetNote(null)
    try {
      await api(`/api/projects/${id}`, { method: "DELETE" })
      setForm((f) => ({ ...f, project_id: null }))
      setDeletePresetOpen(false)
      setPresetNote({ ok: true, text: `Deleted preset “${name}”. Scans stay in history.` })
      setProjects((prev) => (prev ? prev.filter((p) => p.id !== id) : prev))
      setProjectsRev((x) => x + 1)
    } catch (err) {
      setDeletePresetOpen(false)
      setPresetNote({ ok: false, text: `Not deleted: ${apiErrorText(err)}` })
    } finally {
      setPresetBusy(false)
    }
  }

  function copyCli() {
    if (empty) return
    navigator.clipboard.writeText(buildCliCommand(form, toolList)).then(
      () => {
        setCliCopied("yes")
        window.setTimeout(() => setCliCopied(""), 2000)
      },
      () => {
        setCliCopied("no")
        window.setTimeout(() => setCliCopied(""), 3000)
      },
    )
  }

  async function saveToml() {
    setTomlNote(null)
    try {
      const toml = buildTomlConfig(form, toolList, { excludePaths: form.exclude_paths })
      const saved = await saveBlob(new Blob([toml], { type: "text/plain;charset=utf-8" }), ".scanseal.toml")
      if (saved) {
        setTomlNote({ ok: true, text: "Saved .scanseal.toml" })
        window.setTimeout(() => setTomlNote(null), 3000)
      }
    } catch (err) {
      setTomlNote({ ok: false, text: err instanceof Error && err.message ? err.message : "Could not save .scanseal.toml." })
    }
  }

  async function start(authorized: boolean) {
    setBusy(true)
    setProblem(null)
    try {
      const job = await api<{ id: string }>("/api/scans", { method: "POST", body: JSON.stringify(buildRequest(form, authorized)) })
      let next = recentTargets
      if (form.target_url.trim()) next = rememberTarget("web", form.target_url)
      if (form.source_path.trim()) next = rememberTarget("folder", form.source_path)
      if (form.repo_url.trim()) next = rememberTarget("repo", form.repo_url)
      setRecentTargets(next)
      rememberScan(job.id)
      nav("/scan")
    } catch (e) {
      const err = e as ApiError
      setConsentOpen(false)
      setProblem({
        title: err.status === 409 ? "ScanSeal is busy" : "The scan was not started",     // the line below says with what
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
  const activeCount = tools && consent.active ? activeToolsOn(form, tools).length : 0

  return (
    <form onSubmit={submit} className="mx-auto flex min-h-full w-full max-w-[1440px] flex-col px-4 pt-6 sm:px-7">
      <header className="border-b border-line pb-5">
        <h1 ref={h1} tabIndex={-1} className="text-verdict font-bold tracking-[-0.025em] text-paper focus:outline-none">
          New scan
        </h1>
        <p className="mt-1 max-w-[68ch] text-mute">Configure your target, depth profile, and scanners. Nothing runs until you confirm.</p>
      </header>

      <section aria-label="Saved projects" className="sheet mt-5 flex flex-wrap items-center gap-2.5 px-4 py-3">
        <Bookmark className="size-4 shrink-0 text-primary-ink" aria-hidden="true" />
        <label htmlFor="saved-project" className="text-label font-semibold text-paper">
          Saved project
        </label>
        <select
          id="saved-project"
          value={selectedProject ? String(selectedProject.id) : ""}
          onChange={(e) => {
            const value = e.target.value
            setPresetNote(null)
            if (!value) {
              setForm((f) => ({ ...f, project_id: null }))
              return
            }
            const picked = projects?.find((x) => x.id === Number(value))
            if (picked) loadProject(picked)
          }}
          aria-describedby="saved-project-hint"
          className="h-9 min-w-[12rem] max-w-full rounded-md border border-line-strong bg-surface px-2.5 text-label font-medium text-paper transition-colors hover:border-field focus:border-primary"
        >
          <option value="">Ad-hoc scan (not saved)</option>
          {(projects ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
        {selectedProject ? (
          <>
            <Button type="button" variant="secondary" size="sm" onClick={() => void updatePreset()} disabled={presetBusy}>
              <Save aria-hidden="true" />
              {presetBusy ? "Saving…" : "Update preset"}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              onClick={() => {
                setPresetNote(null)
                setDeletePresetOpen(true)
              }}
              disabled={presetBusy}
            >
              <Trash2 aria-hidden="true" />
              Delete preset
            </Button>
          </>
        ) : (
          <Button type="button" variant="secondary" size="sm" onClick={openSavePreset} disabled={presetBusy}>
            <Save aria-hidden="true" />
            Save preset
          </Button>
        )}
        <span id="saved-project-hint" className="min-w-0 text-label text-mute">
          {projects === null
            ? "Loading saved projects…"
            : projectsError
              ? `Saved projects unavailable (${projectsError}).`
              : selectedProject
                ? `${selectedProject.scan_count ?? 0} ${(selectedProject.scan_count ?? 0) === 1 ? "scan" : "scans"} linked. Credentials are never saved.`
                : "Presets store target, profile, tools, and scope — never credentials."}
        </span>
        {projectsError && projects !== null && (
          <button type="button" onClick={reloadProjects} className="cursor-pointer text-label font-semibold text-primary-ink underline">
            Try again
          </button>
        )}
        {presetNote && (
          <p
            role={presetNote.ok ? "status" : "alert"}
            className={cn("basis-full text-label font-medium", presetNote.ok ? "text-safe-ink" : "text-danger-ink")}
          >
            {presetNote.text}
          </p>
        )}
      </section>

      <div className="mt-6 grid items-start gap-6 pb-6 xl:grid-cols-[minmax(0,1.08fr)_minmax(0,0.92fr)] xl:items-stretch">
        {/* Left column: Target, Profile, and Web Auth */}
        <div className="grid gap-5">
          <Section title="Target" hint="Scan a running web app, source code, or both. At least one target is required.">
            <div className="grid gap-5">
              <Field
                label="Web app address"
                htmlFor="target"
                error={urlError}
                hint="Optional if scanning code only. Example: http://127.0.0.1:8000"
              >
                <TargetInput
                  id="target"
                  kind="web"
                  icon={Globe}
                  value={form.target_url}
                  onChange={(v) => set({ target_url: v })}
                  suggestions={webSuggestions}
                  onDismiss={(v) => handleDismiss("web", v)}
                  placeholder="https:// or http://127.0.0.1:8000"
                  inputMode="url"
                  invalid={!!urlError}
                  describedBy="target-msg"
                />
              </Field>

              {form.scope.length > 0 && (
                <div className="well flex flex-wrap items-center gap-2 px-3 py-2 text-label">
                  <span className="font-semibold text-mute">Allowed scope:</span>
                  {form.scope.map((host) => (
                    <span
                      key={host}
                      className="inline-flex items-center gap-1 rounded border border-line-strong bg-surface px-2 py-0.5 font-mono text-[11.5px] text-paper"
                    >
                      {host}
                      <button
                        type="button"
                        aria-label={`Remove ${host} from allowed scope`}
                        onClick={() => set({ scope: form.scope.filter((h) => h !== host) })}
                        className="cursor-pointer rounded text-mute hover:text-paper"
                      >
                        <X className="size-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                  <button
                    type="button"
                    onClick={() => set({ scope: [] })}
                    className="ml-auto cursor-pointer text-[11.5px] font-semibold text-primary-ink hover:underline"
                  >
                    Clear scope
                  </button>
                </div>
              )}

              {form.exclude_paths && form.exclude_paths.length > 0 && (
                <div className="well flex flex-wrap items-center gap-2 px-3 py-2 text-label">
                  <span className="font-semibold text-mute">Excluded paths:</span>
                  {form.exclude_paths.map((pattern) => (
                    <span
                      key={pattern}
                      title={pattern}
                      className="inline-flex items-center gap-1 rounded border border-line-strong bg-surface px-2 py-0.5 font-mono text-[11.5px] text-paper"
                    >
                      {pattern}
                      <button
                        type="button"
                        aria-label={`Remove ${pattern} from excluded paths`}
                        onClick={() => set({ exclude_paths: (form.exclude_paths ?? []).filter((p) => p !== pattern) })}
                        className="cursor-pointer rounded text-mute hover:text-paper"
                      >
                        <X className="size-3" aria-hidden="true" />
                      </button>
                    </span>
                  ))}
                  <button
                    type="button"
                    onClick={() => set({ exclude_paths: [] })}
                    className="ml-auto cursor-pointer text-[11.5px] font-semibold text-primary-ink hover:underline"
                  >
                    Clear excluded paths
                  </button>
                </div>
              )}

              <div className="border-t border-line pt-4">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <span className="text-label font-semibold text-paper">Code target</span>
                  <div role="tablist" aria-label="Code target type" className="inline-flex rounded-md border border-line-strong bg-well p-0.5">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={codeMode === "folder"}
                      onClick={() => switchCodeMode("folder")}
                      className={cn(
                        "inline-flex cursor-pointer items-center gap-1.5 rounded px-2.5 py-1 text-label font-semibold transition-colors",
                        codeMode === "folder" ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
                      )}
                    >
                      <FolderOpen className="size-3.5" aria-hidden="true" />
                      Local folder
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={codeMode === "repo"}
                      onClick={() => switchCodeMode("repo")}
                      className={cn(
                        "inline-flex cursor-pointer items-center gap-1.5 rounded px-2.5 py-1 text-label font-semibold transition-colors",
                        codeMode === "repo" ? "bg-select text-primary-ink" : "text-mute hover:text-paper",
                      )}
                    >
                      <GitBranch className="size-3.5" aria-hidden="true" />
                      GitHub repo
                    </button>
                  </div>
                </div>

                {codeMode === "folder" ? (
                  <div>
                    <Field label="Source folder" htmlFor="folder" hint="Scans code, dependencies, and secrets locally on this machine.">
                      <div className="flex gap-2">
                        <TargetInput
                          id="folder"
                          kind="folder"
                          value={form.source_path}
                          onChange={(v) => set({ source_path: v })}
                          suggestions={folderSuggestions}
                          onDismiss={(v) => handleDismiss("folder", v)}
                          placeholder="C:\projects\my-app"
                          describedBy="folder-msg"
                        />
                        {desktop?.pick_folder && (
                          <Button
                            type="button"
                            variant="secondary"
                            onClick={async () => {
                              const dir = await desktop.pick_folder?.()
                              if (dir) set({ source_path: dir })
                            }}
                          >
                            <FolderOpen aria-hidden="true" />
                            Browse…
                          </Button>
                        )}
                      </div>
                    </Field>
                    {repoCfg?.found && repoCfg.config && (
                      <div
                        role="status"
                        className="mt-3 flex flex-wrap items-center gap-3 rounded-lg border border-primary/35 bg-select/60 px-3.5 py-2.5 text-label"
                      >
                        <FileCode2 className="size-4 shrink-0 text-primary-ink" aria-hidden="true" />
                        <div className="min-w-0 flex-1 break-words text-paper">
                          <span className="font-semibold">Found </span>
                          <code className="font-mono text-[12px]">.scanseal.toml</code>
                          <span
                            className="text-mute"
                            title={repoCfg.config.exclude_paths?.length ? repoCfg.config.exclude_paths.join("\n") : undefined}
                          >
                            {" — "}
                            {[
                              repoCfg.config.profile ? `${repoCfg.config.profile} profile` : "",
                              repoCfg.config.tools ? `${Object.keys(repoCfg.config.tools).length} tool toggle(s)` : "",
                              repoCfg.config.licenses !== undefined ? `licenses ${repoCfg.config.licenses ? "on" : "off"}` : "",
                              repoCfg.config.scope?.length ? `scope: ${repoCfg.config.scope.join(", ")}` : "",
                              repoCfg.config.exclude_paths?.length
                                ? `${repoCfg.config.exclude_paths.length} excluded path ${repoCfg.config.exclude_paths.length === 1 ? "pattern" : "patterns"}`
                                : "",
                            ]
                              .filter(Boolean)
                              .join(" · ") || "repo scan settings"}
                          </span>
                        </div>
                        <Button
                          type="button"
                          size="sm"
                          variant={repoCfgApplied ? "secondary" : "default"}
                          onClick={() => {
                            if (!repoCfg.config) return
                            setForm((f) => applyRepoConfig(f, repoCfg.config!, toolList))
                            setRepoCfgApplied(true)
                          }}
                        >
                          {repoCfgApplied ? (
                            <>
                              <Check className="size-3.5" aria-hidden="true" />
                              Applied
                            </>
                          ) : (
                            "Apply repo settings"
                          )}
                        </Button>
                      </div>
                    )}
                    {repoCfg?.found && repoCfg.error && (
                      <div
                        role="status"
                        className="mt-3 flex items-start gap-2.5 rounded-lg border border-caution/35 bg-caution/10 px-3.5 py-2.5 text-label text-paper"
                      >
                        <AlertTriangle className="mt-0.5 size-4 shrink-0 text-caution-ink" aria-hidden="true" />
                        <span className="min-w-0 break-words">
                          Ignoring invalid <code className="font-mono text-[12px]">.scanseal.toml</code>: {repoCfg.error}
                        </span>
                      </div>
                    )}
                  </div>
                ) : (
                  <div>
                    <Field
                      label="GitHub repository address"
                      htmlFor="repo"
                      error={repoMsg}
                      hint="Public repositories only. Cloned locally, scanned, then deleted immediately. Requires Git."
                    >
                      <TargetInput
                        id="repo"
                        kind="repo"
                        icon={GitBranch}
                        value={form.repo_url}
                        onChange={(v) => set({ repo_url: v })}
                        suggestions={repoSuggestions}
                        onDismiss={(v) => handleDismiss("repo", v)}
                        placeholder="https://github.com/owner/repository"
                        inputMode="url"
                        invalid={!!repoMsg}
                        describedBy="repo-msg"
                      />
                    </Field>
                    {form.repo_url.trim() && (
                      <label className="mt-3 flex max-w-[65ch] cursor-pointer items-start gap-3">
                        <Checkbox checked={form.shallow} onChange={(e) => set({ shallow: e.target.checked })} className="mt-1" />
                        <span>
                          <span className="font-semibold text-paper">Latest commit only</span>
                          <span className="block text-label text-mute">
                            Faster, but skips git history so a secret removed in an older commit is not detected.
                          </span>
                        </span>
                      </label>
                    )}
                  </div>
                )}
              </div>
            </div>
          </Section>

          <Section title="Scan profile" hint="Passive profiles only observe. Active profiles send test payloads and ask for confirmation.">
            {profiles ? (
              <ProfileCards
                profiles={profiles}
                value={form.profile}
                onChange={(id) => {
                  setRepoCfgApplied(false)
                  setForm((f) => withProfile(f, id, toolList))
                }}
              />
            ) : (
              <p className="text-mute">{profileError ? `Profiles could not be loaded: ${profileError}` : "Loading profiles…"}</p>
            )}
          </Section>

          <Fold title="API & authentication" summary={web ? (form.auth.mode === "none" ? "Unauthenticated" : `Auth: ${form.auth.mode}`) : "Requires web target"}>
            {!web ? (
              <p className="text-label text-mute">Enter a web app address above to configure OpenAPI specs, GraphQL introspection, or authenticated scanning.</p>
            ) : (
              <div className="flex flex-col gap-5">
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label="API definition (OpenAPI)" htmlFor="spec" hint="URL on the same host, or a local .json / .yaml file.">
                    <Input id="spec" value={form.api_spec} onChange={(e) => set({ api_spec: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="spec-msg" />
                  </Field>
                  <Field label="GraphQL endpoint" htmlFor="gql" hint="On the same host. ZAP reads its schema by introspection.">
                    <Input id="gql" value={form.graphql_url} onChange={(e) => set({ graphql_url: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="gql-msg" />
                  </Field>
                </div>

                <div role="radiogroup" aria-label="Login for the scan" className="flex flex-wrap items-center gap-2">
                  <span className="mr-2 text-label font-semibold text-paper">Scan while logged in</span>
                  {MODES.map((m) => (
                    <label
                      key={m.id}
                      className={cn(
                        "cursor-pointer rounded-md border px-3 py-1.5 text-label font-semibold transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-focus",
                        form.auth.mode === m.id
                          ? "border-primary bg-select text-primary-ink"
                          : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
                      )}
                    >
                      <input type="radio" name="auth-mode" value={m.id} checked={form.auth.mode === m.id} onChange={() => setAuth({ mode: m.id })} className="sr-only" />
                      {m.label}
                    </label>
                  ))}
                </div>

                {form.auth.mode === "header" && (
                  <Field
                    label="Header"
                    htmlFor="auth-header"
                    hint="Header auth is sent by ZAP and all web/API scanners (origin-scoped, never followed off-host). Never stored, logged, or shown in reports."
                  >
                    <Input
                      id="auth-header"
                      type="password"
                      value={form.auth.header}
                      onChange={(e) => setAuth({ header: e.target.value })}
                      placeholder="Authorization: Bearer …"
                      autoComplete="off"
                      spellCheck={false}
                      aria-describedby="auth-header-msg"
                    />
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
                    <Field label="Password" htmlFor="auth-pass" hint="Form login is used by ZAP only. Never stored, logged, or shown in reports.">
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
                      hint="Text or pattern that only appears when logged in, such as Sign out."
                    >
                      <Input id="auth-in" value={form.auth.logged_in_regex} onChange={(e) => setAuth({ logged_in_regex: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-in-msg" />
                    </Field>
                    <Field label="Page that shows it" htmlFor="auth-check" hint="Optional. Defaults to the web app address.">
                      <Input id="auth-check" value={form.auth.check_url} onChange={(e) => setAuth({ check_url: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-check-msg" />
                    </Field>
                    <Field label="Logged-out pattern" htmlFor="auth-out" hint="Optional. Defaults to a redirect to the login page.">
                      <Input id="auth-out" value={form.auth.logged_out_regex} onChange={(e) => setAuth({ logged_out_regex: e.target.value })} autoComplete="off" spellCheck={false} aria-describedby="auth-out-msg" />
                    </Field>
                  </div>
                )}
              </div>
            )}
          </Fold>
        </div>

        {/* Right column: Live Scan Plan & Enabled Scanners — matches exact height of the left column on xl+ */}
        <div className="relative xl:min-h-0">
          <div className="flex flex-col gap-5 xl:absolute xl:inset-0">
            {staleNote && (
              <div role="status" className="flex shrink-0 items-start gap-3 rounded-lg border border-caution/35 bg-caution/10 px-4 py-3 text-label">
                <AlertTriangle className="mt-0.5 size-4 shrink-0 text-caution-ink" aria-hidden="true" />
                <p className="text-paper">
                  {staleNote}{" "}
                  <Link to="/tools" className="font-semibold text-primary-ink underline">
                    Refresh on Tools
                  </Link>
                </p>
              </div>
            )}

            <Section
              title="Scanners"
              hint="Defaults follow the chosen profile. Toggle individual scanners on or off for this run."
              className="flex flex-col xl:min-h-0 xl:flex-1"
              bodyClassName="flex flex-col xl:min-h-0 xl:flex-1"
              right={
                summary && (
                  <div className="flex items-center gap-2">
                    <Tag tone={summary.missingInProfile ? "caution" : "safe"}>
                      {summary.on} of {summary.total} on
                    </Tag>
                    {summary.missingInProfile > 0 && <Tag tone="caution">{summary.missingInProfile} not installed</Tag>}
                  </div>
                )
              }
            >
              {/* Compact live scan-mode readout */}
              <div className="well mb-4 flex shrink-0 flex-wrap items-center gap-3 px-3.5 py-2.5 text-label">
                {consent.active ? (
                  <ShieldAlert className="size-4 shrink-0 text-caution-ink" aria-hidden="true" />
                ) : (
                  <Shield className="size-4 shrink-0 text-safe-ink" aria-hidden="true" />
                )}
                <span className="text-paper">
                  <strong className="capitalize">{form.profile}</strong>:{" "}
                  {consent.active ? `sends attack traffic (${activeCount} active ${activeCount === 1 ? "tool" : "tools"})` : "passive observation only"}
                </span>
                {profile && timeEstimate(profile.label) && (
                  <span className="ml-auto font-mono text-[11.5px] text-mute">{timeEstimate(profile.label)}</span>
                )}
              </div>

              {(form.source_path.trim() || form.repo_url.trim()) && (
                <label className="mb-4 flex max-w-[65ch] shrink-0 cursor-pointer items-start gap-3">
                  <Checkbox checked={form.licenses} onChange={(e) => set({ licenses: e.target.checked })} className="mt-1" />
                  <span>
                    <span className="font-semibold text-paper">License notes</span>
                    <span className="block text-label text-mute">
                      Lists copyleft and unknown dependency licenses as a compliance note (Low or Info). Uses Trivy.
                    </span>
                  </span>
                </label>
              )}

              <div className="max-h-[34rem] overflow-y-auto pr-1 xl:min-h-0 xl:max-h-none xl:flex-1">
                {tools ? (
                  <ToolToggles
                    tools={tools}
                    form={form}
                    onToggle={(t, on) => {
                      setRepoCfgApplied(false)
                      setForm((f) => withTool(f, t, on))
                    }}
                  />
                ) : toolsError ? (
                  <p className="text-mute">
                    Tool status is unavailable ({toolsError}). Profile defaults apply.{" "}
                    <button type="button" onClick={refresh} className="font-semibold text-primary-ink underline">
                      Try again
                    </button>
                  </p>
                ) : (
                  <p className="text-mute">Checking which tools are installed…</p>
                )}
              </div>
            </Section>
          </div>
        </div>
      </div>

      {/* Pinned Launch Bar */}
      <div className="sticky bottom-0 mt-auto border-t border-line bg-ground/95 pb-5 pt-4 backdrop-blur-xs">
        {problem && (
          <div role="alert" className="mb-3 rounded-lg border border-danger/40 bg-danger/10 px-4 py-3">
            <p className="font-bold text-danger-ink">{problem.title}</p>
            <ul className="mt-1 text-label text-paper">
              {problem.lines.map((l) => (
                <li key={l}>{l}</li>
              ))}
            </ul>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3">
          <p className="min-w-0 flex-[1_1_14rem] text-label text-mute">
            {running ? (
              <>
                A scan is already running.{" "}
                <Link to="/scan" className="font-semibold text-primary-ink underline">
                  Open Live scan
                </Link>
              </>
            ) : loading ? (
              "Checking tools and profiles…"
            ) : empty ? (
              "Enter a web app address, local folder, or GitHub repository to begin."
            ) : (
              <Dotted
                items={[
                  <span key="p" className="font-semibold capitalize text-paper">{form.profile} profile</span>,
                  profile ? timeEstimate(profile.label) : "",
                  consent.active ? <span key="a" className="text-caution-ink">sends attack traffic</span> : <span key="a" className="text-safe-ink">passive only</span>,
                  activeCount ? `${activeCount} active tools` : "",
                ]}
              />
            )}
          </p>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={copyCli}
              disabled={empty}
              title={empty ? "Enter a target first" : buildCliCommand(form, toolList)}
            >
              {cliCopied === "yes" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
              {cliCopied === "yes" ? "Copied CLI" : "Copy CLI command"}
            </Button>
            <Button
              type="button"
              variant="secondary"
              size="sm"
              onClick={() => void saveToml()}
              title="Save the current settings as a repo-local .scanseal.toml"
            >
              <Download aria-hidden="true" />
              Save as .scanseal.toml
            </Button>
            <Button type="submit" disabled={!canStart}>
              <Play className="size-3.5" aria-hidden="true" />
              {consent.needed ? "Review and start" : "Start scan"}
            </Button>
          </div>
        </div>
        {cliCopied === "no" && (
          <p role="status" className="mt-2 text-label font-medium text-danger-ink">
            Copy failed — clipboard access is not available.
          </p>
        )}
        {tomlNote && (
          <p
            role={tomlNote.ok ? "status" : "alert"}
            className={cn("mt-2 text-label font-medium", tomlNote.ok ? "text-safe-ink" : "text-danger-ink")}
          >
            {tomlNote.ok ? tomlNote.text : `Not saved: ${tomlNote.text}`}
          </p>
        )}
      </div>

      <Dialog open={savePresetOpen} onOpenChange={(open) => !presetBusy && setSavePresetOpen(open)}>
        <DialogContent className="p-5">
          <DialogTitle>Save scan preset</DialogTitle>
          <DialogDescription className="mt-2 text-label">
            Save the current target, profile, tools, and scope for reuse. Credentials and authorization are never stored.
          </DialogDescription>
          <form onSubmit={createPreset} className="mt-4 grid gap-3">
            <div className="grid gap-1">
              <label htmlFor="preset-name" className="text-label font-semibold text-paper">
                Preset name
              </label>
              <Input
                id="preset-name"
                value={presetName}
                onChange={(e) => {
                  setPresetName(e.target.value)
                  setPresetError("")
                }}
                maxLength={80}
                placeholder="e.g. Shop API — staging"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
            {presetError && (
              <p role="alert" className="text-label font-medium text-danger-ink">
                {presetError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" disabled={presetBusy} onClick={() => setSavePresetOpen(false)}>
                Cancel
              </Button>
              <Button type="submit" size="sm" disabled={presetBusy || !presetName.trim()}>
                {presetBusy ? "Saving…" : "Save preset"}
              </Button>
            </div>
          </form>
        </DialogContent>
      </Dialog>

      {selectedProject && (
        <Dialog open={deletePresetOpen} onOpenChange={(open) => !presetBusy && setDeletePresetOpen(open)}>
          <DialogContent className="p-5">
            <DialogTitle>Delete preset “{selectedProject.name}”?</DialogTitle>
            <DialogDescription className="mt-2 text-label">
              Saved scans stay in your history; they just no longer link to this preset. This cannot be undone.
            </DialogDescription>
            <div className="mt-5 flex justify-end gap-2">
              <Button type="button" variant="secondary" size="sm" disabled={presetBusy} onClick={() => setDeletePresetOpen(false)}>
                Cancel
              </Button>
              <Button type="button" variant="danger" size="sm" disabled={presetBusy} onClick={() => void deletePreset()}>
                <Trash2 aria-hidden="true" />
                {presetBusy ? "Deleting…" : "Delete preset"}
              </Button>
            </div>
          </DialogContent>
        </Dialog>
      )}

      <ConsentDialog open={consentOpen} onOpenChange={setConsentOpen} consent={consent} activeTools={activeToolsOn(form, toolList)} busy={busy} onConfirm={start} />
    </form>
  )
}
