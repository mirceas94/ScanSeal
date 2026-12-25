// Scan form model for the New scan screen: what the user typed -> the POST /api/scans body, plus the same
// "is this scan active / does it need consent" rules the server applies (the server stays the authority).

export interface ProfileInfo {
  id: string
  label: string
  active: boolean
}

export interface ToolInfo {
  name: string
  title: string
  purpose: string
  phase: "network" | "sast" | "dependency" | "dast"
  tier: string
  active: boolean
  installed: boolean
  version: string
  hint: { method?: string; command?: string; url?: string; target?: string } // target: what the install endpoint is asked for (winget only)
  winget?: string // package id, shown in the update command
  pip?: string
  pip_pin?: string
  venv_broken?: boolean // the app's own Python environment for this tool lost its Python: run the installer again
  managed?: boolean // a pip tool in the app's own venv ({app}\pytools): the app updates it
  own_copy?: boolean // a pip tool the user installed: Update installs the app's own copy beside it
  removable?: boolean // the app's own copy (venv or {app}\bin download): the Remove button; never a copy the user installed
  url?: string // release page, for tools with no package
  in_scan: boolean
  switchable: boolean
  opt_in: boolean
  defaults: Record<string, boolean> // does it run per profile when nothing is changed (decided by the server)
}

export type AuthMode = "none" | "header" | "form"

export interface AuthState {
  mode: AuthMode
  header: string
  login_url: string
  username: string
  password: string
  username_field: string
  password_field: string
  logged_in_regex: string
  check_url: string
  logged_out_regex: string
}

export interface ScanForm {
  target_url: string
  source_path: string
  repo_url: string // a public GitHub repository: downloaded for the scan, then deleted
  shallow: boolean // repo only: latest commit, no history
  licenses: boolean // Trivy license notes (compliance, Low/Info); only for a folder or repository
  profile: string
  scope: string[] // allowed hosts (populated e.g. from .scanseal.toml)
  tools: Record<string, boolean> // explicit overrides only; absent = follow the profile
  api_spec: string
  graphql_url: string
  auth: AuthState
  project_id?: number | null // saved project preset; absent/null = ad-hoc scan
  exclude_paths?: string[] // repo-relative globs sent with the scan (merged with settings on the server)
}

/** Saved project (scan preset) from GET /api/projects. Never carries credentials. */
export interface Project {
  id: number
  name: string
  target_url: string
  source_path: string
  repo_url: string
  shallow: boolean
  profile: string
  api_spec: string
  graphql_url: string
  scope: string[]
  tools: Record<string, boolean>
  licenses: boolean
  created: number
  updated: number
  scan_count?: number
  last_scan_at?: number | null
}

/** Body for POST/PUT /api/projects: allowlisted form fields only, never auth or authorized. */
export interface ProjectPayload {
  name: string
  target_url: string
  source_path: string
  repo_url: string
  shallow: boolean
  profile: string
  api_spec: string
  graphql_url: string
  scope: string[]
  tools: Record<string, boolean>
  licenses: boolean
}

export interface RepoConfigData {
  version?: number
  profile?: string
  fail_on?: string
  licenses?: boolean
  scope?: string[]
  exclude_paths?: string[]
  tools?: Record<string, boolean>
}

export interface RepoConfigPreview {
  found: boolean
  config?: RepoConfigData
  error?: string
}

const emptyAuth = (): AuthState => ({
  mode: "none", header: "", login_url: "", username: "", password: "",
  username_field: "username", password_field: "password", logged_in_regex: "", check_url: "", logged_out_regex: "",
})

export const emptyForm = (): ScanForm => ({
  target_url: "", source_path: "", repo_url: "", shallow: false, licenses: false, profile: "standard", scope: [], tools: {}, api_spec: "", graphql_url: "", auth: emptyAuth(),
  project_id: null, exclude_paths: [],
})

/** Load a saved project into the form. Auth fields are left untouched (never stored in projects). */
export function applyProject(f: ScanForm, p: Project): ScanForm {
  const source = (p.source_path ?? "").trim()
  const repo = (p.repo_url ?? "").trim()
  return {
    ...f,
    target_url: p.target_url ?? "",
    // Source folder and GitHub repository are mutually exclusive in the form: prefer the folder if both exist.
    source_path: source,
    repo_url: source ? "" : repo,
    shallow: !!p.shallow,
    licenses: !!p.licenses,
    profile: p.profile || "standard",
    scope: Array.isArray(p.scope) ? [...p.scope] : [],
    tools: p.tools && typeof p.tools === "object" ? { ...p.tools } : {},
    api_spec: p.api_spec ?? "",
    graphql_url: p.graphql_url ?? "",
    auth: f.auth,
    project_id: p.id,
    exclude_paths: f.exclude_paths ?? [],
  }
}

/** Allowlisted payload for saving a project preset: never includes auth or authorized. */
export function projectPayload(f: ScanForm, name: string): ProjectPayload {
  return {
    name: name.trim(),
    target_url: f.target_url.trim(),
    source_path: f.source_path.trim(),
    repo_url: f.repo_url.trim(),
    shallow: !!f.shallow,
    profile: f.profile,
    api_spec: f.api_spec.trim(),
    graphql_url: f.graphql_url.trim(),
    scope: [...f.scope],
    tools: { ...f.tools },
    licenses: !!f.licenses,
  }
}

/** Default state of a tool in a profile: the server computes it from the real orchestrator rules. */
export function defaultOn(t: ToolInfo, profile: string): boolean {
  return t.defaults[profile] ?? true
}

export function toolOn(t: ToolInfo, f: ScanForm): boolean {
  if (!t.installed) return false
  return t.switchable && t.name in f.tools ? f.tools[t.name] : defaultOn(t, f.profile)
}

export function withTool(f: ScanForm, t: ToolInfo, on: boolean): ScanForm {
  if (!t.installed) return f
  const tools = { ...f.tools }
  if (on === defaultOn(t, f.profile)) delete tools[t.name]
  else tools[t.name] = on
  return { ...f, tools }
}

/** Profile changes move the defaults, so overrides that now equal the default are dropped. */
export function withProfile(f: ScanForm, profile: string, tools: ToolInfo[]): ScanForm {
  const next = { ...f, profile, tools: {} as Record<string, boolean> }
  for (const [name, on] of Object.entries(f.tools)) {
    const t = tools.find((x) => x.name === name)
    if (t && on !== defaultOn(t, profile)) next.tools[name] = on
  }
  return next
}

/** Apply settings from a repo's `.scanseal.toml` onto the scan form (never bypasses consent). */
export function applyRepoConfig(f: ScanForm, cfg: RepoConfigData, tools: ToolInfo[]): ScanForm {
  let next: ScanForm = cfg.profile ? withProfile(f, cfg.profile, tools) : { ...f, tools: { ...f.tools } }
  if (typeof cfg.licenses === "boolean") next = { ...next, licenses: cfg.licenses }
  if (Array.isArray(cfg.scope)) next = { ...next, scope: [...cfg.scope] }
  if (Array.isArray(cfg.exclude_paths)) next = { ...next, exclude_paths: [...cfg.exclude_paths] }
  if (cfg.tools) {
    for (const [name, on] of Object.entries(cfg.tools)) {
      const info = tools.find((t) => t.name === name)
      if (info) {
        if (on === defaultOn(info, next.profile)) delete next.tools[name]
        else next.tools[name] = on
      } else {
        next.tools[name] = on
      }
    }
  }
  return next
}

export function hostOf(url: string): string {
  try {
    return new URL(url.trim()).hostname.toLowerCase().replace(/^\[|\]$/g, "")
  } catch {
    return ""
  }
}

export function isLoopback(host: string): boolean {
  return host === "localhost" || host.endsWith(".localhost") || host === "::1" || /^127(\.\d{1,3}){3}$/.test(host)
}

export const hasWebTarget = (f: ScanForm) => f.target_url.trim() !== ""

export function isActive(f: ScanForm, profiles: ProfileInfo[], tools: ToolInfo[]): boolean {
  if (!hasWebTarget(f)) return false
  if (profiles.find((p) => p.id === f.profile)?.active) return true
  return Object.entries(f.tools).some(([n, on]) => on && tools.find((t) => t.name === n && t.installed)?.active)
}

export function activeToolsOn(f: ScanForm, tools: ToolInfo[]): ToolInfo[] {
  return tools.filter((t) => t.in_scan && t.active && toolOn(t, f) && (t.phase === "network" || t.phase === "dast"))
}

const sqlmapOn = (f: ScanForm, tools: ToolInfo[]) => {
  if (!hasWebTarget(f) || f.tools.sqlmap !== true) return false
  const t = tools.find((x) => x.name === "sqlmap")
  return t ? t.installed : true
}

export interface Consent {
  needed: boolean
  active: boolean
  sqlmap: boolean
  host: string
  loopback: boolean
  needsAuthorization: boolean // the server refuses an active scan of a non-loopback host without it
}

export function consentFor(f: ScanForm, profiles: ProfileInfo[], tools: ToolInfo[]): Consent {
  const host = hostOf(f.target_url)
  const loopback = isLoopback(host)
  const active = isActive(f, profiles, tools)
  const sqlmap = sqlmapOn(f, tools)
  // Every active scan and every SQLMap run is confirmed; only a host that is not this computer also needs the
  // "I own it or have permission" tick (the server refuses an active remote scan without it).
  return { needed: active || sqlmap, active, sqlmap, host, loopback, needsAuthorization: active && !loopback }
}

/** "(~1-3 min)" -> "about 1-3 min"; "up to 1 hour" -> "up to 1 hour"; otherwise "". */
export function timeEstimate(label: string): string {
  const paren = /\(~?([^)]+)\)\s*$/.exec(label)?.[1]
  if (paren) return `about ${paren}`
  return /up to [\w ]+$/i.exec(label)?.[0] ?? ""
}

/** Request body: empty fields are left out; only the fields of the chosen auth mode are sent. */
export function buildRequest(f: ScanForm, authorized: boolean) {
  const body: Record<string, unknown> = { profile: f.profile }
  const put = (k: string, v: string) => v.trim() && (body[k] = v.trim())
  put("target_url", f.target_url)
  put("source_path", f.source_path)
  if (put("repo_url", f.repo_url) && f.shallow) body.shallow = true
  if (f.licenses && (f.source_path.trim() || f.repo_url.trim())) body.licenses = true // a web-only scan has no packages
  if (hasWebTarget(f)) {
    put("api_spec", f.api_spec)
    put("graphql_url", f.graphql_url)
  }
  if (Object.keys(f.tools).length) body.tools = f.tools
  if (f.scope.length) body.scope = f.scope
  if (f.project_id !== null && f.project_id !== undefined) body.project_id = f.project_id
  const excludePaths = (f.exclude_paths ?? []).map((p) => p.trim()).filter(Boolean)
  if (excludePaths.length) body.exclude_paths = excludePaths
  if (authorized) body.authorized = true
  const a = f.auth
  if (hasWebTarget(f) && a.mode !== "none") {
    const auth: Record<string, string> = {}
    const set = (k: string, v: string) => v.trim() && (auth[k] = v.trim())
    if (a.mode === "header") set("header", a.header)
    else {
      set("login_url", a.login_url)
      if (a.username) auth.username = a.username
      if (a.password) auth.password = a.password
      set("username_field", a.username_field)
      set("password_field", a.password_field)
    }
    const rx = (k: string, v: string) => v.trim() && (auth[k] = v) // a regex keeps its spaces: ' Logout ' is not 'Logout'
    rx("logged_in_regex", a.logged_in_regex)
    set("check_url", a.check_url)
    rx("logged_out_regex", a.logged_out_regex)
    body.auth = auth
  }
  return body
}

/** A user name or password inside the address (http://user:pass@host) is a credential, not an address. */
export function hasUserinfo(url: string): boolean {
  try {
    const u = new URL(url.trim())
    return !!(u.username || u.password)
  } catch {
    return false
  }
}

/** Quick feedback only; the server decides. A repository is https://github.com/<owner>/<repo>, never combined with a folder. */
export function repoError(f: Pick<ScanForm, "repo_url" | "source_path">): string {
  const u = f.repo_url.trim()
  if (!u) return ""
  if (f.source_path.trim()) return "Choose a source folder or a repository, not both."
  return /^https:\/\/github\.com\/[\w-]+\/[\w.-]+?(\.git)?\/?$/i.test(u) ? "" : "Use the repository address: https://github.com/owner/repository"
}

export function targetError(url: string): string {
  if (!url.trim()) return ""
  if (!/^https?:\/\/\S+$/i.test(url.trim())) return "Use a full address that starts with http:// or https://"
  return hasUserinfo(url) ? "Remove the user name and password from the address; use Advanced, Login instead." : ""
}
