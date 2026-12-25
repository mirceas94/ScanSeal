// Pure builders for the "Copy CLI command" and "Save as .scanseal.toml" actions.
// Type-only imports keep this module runnable directly under `node --test` (Node type stripping).
import type { ScanForm, ToolInfo } from "./scan.ts"

export interface CliCommandOptions {
  /** Emit --authorized only when the caller explicitly confirms ownership or permission. Defaults to false. */
  authorized?: boolean
}

export interface TomlConfigOptions {
  /** Exit-code threshold written as fail_on. Defaults to "high"; invalid values fall back to "high". */
  failOn?: string
  /** Repo-relative exclusion globs written as exclude_paths. */
  excludePaths?: string[]
}

const FAIL_ON_VALUES = new Set(["critical", "high", "medium", "low", "info", "none"])
const PROFILE_VALUES = new Set(["quick", "standard", "deep"])
const BARE_ARG = /^[A-Za-z0-9_./:\\+-]+$/
const BARE_TOML_KEY = /^[A-Za-z0-9_]+$/

function compareNames(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0
}

/** Quote one PowerShell argument only when it contains whitespace or shell-significant characters. */
function quoteArg(value: string): string {
  if (value === "") return '""'
  if (BARE_ARG.test(value)) return value
  // Inside PowerShell double quotes, backtick escapes backtick, double quote, and dollar expansion.
  const escaped = value.replace(/[`"$]/g, (ch) => "`" + ch)
  return `"${escaped}"`
}

/** Remove any userinfo (user name and password) from an http(s) URL before it can reach a copied command. */
function stripUrlCredentials(raw: string): string {
  const s = raw.trim()
  if (!s) return ""
  try {
    const u = new URL(s)
    if (!u.username && !u.password) return s
    u.username = ""
    u.password = ""
    const out = u.toString()
    // URL adds a trailing slash to a bare origin; preserve the user's shorthand when no path/query/hash existed.
    if (out.endsWith("/") && !s.endsWith("/") && u.pathname === "/" && !u.search && !u.hash) return out.slice(0, -1)
    return out
  } catch {
    return s
  }
}

function defaultToolOn(t: ToolInfo, profile: string): boolean {
  return t.defaults[profile] ?? true
}

/** Switchable tools whose effective state in the form differs from the selected profile's default, sorted by name. */
function toolOverrides(form: ScanForm, tools: ToolInfo[]): { name: string; on: boolean }[] {
  const out: { name: string; on: boolean }[] = []
  const sorted = tools.filter((t) => t.switchable).slice().sort((a, b) => compareNames(a.name, b.name))
  for (const t of sorted) {
    const def = defaultToolOn(t, form.profile)
    const hasOverride = Object.prototype.hasOwnProperty.call(form.tools, t.name)
    const effective = hasOverride ? form.tools[t.name] === true : def
    if (effective !== def) out.push({ name: t.name, on: effective })
  }
  return out
}

function cleanList(values: string[]): string[] {
  return values.map((v) => v.trim()).filter(Boolean)
}

/** Build the exact PowerShell-safe `scanseal-cli.exe scan ...` command matching the New scan form. */
export function buildCliCommand(form: ScanForm, tools: ToolInfo[], options?: CliCommandOptions): string {
  const parts: string[] = ["scanseal-cli.exe", "scan"]

  const target = stripUrlCredentials(form.target_url)
  if (target) parts.push("--target", quoteArg(target))

  const source = form.source_path.trim()
  if (source) parts.push("--source", quoteArg(source))

  const repo = stripUrlCredentials(form.repo_url)
  if (repo) {
    parts.push("--repo", quoteArg(repo))
    if (form.shallow) parts.push("--shallow")
  }

  const profile = form.profile.trim() || "standard"
  parts.push("--profile", quoteArg(profile))

  const apiSpec = stripUrlCredentials(form.api_spec)
  if (apiSpec) parts.push("--api-spec", quoteArg(apiSpec))

  const graphql = stripUrlCredentials(form.graphql_url)
  if (graphql) parts.push("--graphql-url", quoteArg(graphql))

  if (form.licenses) parts.push("--licenses")

  for (const host of cleanList(form.scope)) parts.push("--scope", quoteArg(host))

  for (const t of toolOverrides(form, tools)) parts.push(t.on ? "--enable" : "--disable", quoteArg(t.name))

  // Never copy a raw Authorization header or password into the command: only reference the environment variable.
  if (form.auth.mode === "header" || form.auth.header.trim() !== "") {
    parts.push("--auth-header-env", "SCANSEAL_AUTH_HEADER")
  }

  // Active scans of remote hosts need consent, so only emit --authorized when explicitly requested.
  if (options?.authorized === true) parts.push("--authorized")

  return parts.join(" ")
}

/** Build a CLI command from a stored scan row (Results screen). Imported SARIF pseudo-scans have no runnable source. */
export function buildCliCommandFromScan(scan: { target_url: string; source_path: string; profile: string }): string {
  const parts: string[] = ["scanseal-cli.exe", "scan"]

  const target = stripUrlCredentials(scan.target_url)
  if (target) parts.push("--target", quoteArg(target))

  const rawSource = scan.source_path.trim()
  if (rawSource && !/^imported\s*:/i.test(rawSource)) {
    const source = stripUrlCredentials(rawSource)
    const flag = /^https:\/\/github\.com\//i.test(source) ? "--repo" : "--source"
    parts.push(flag, quoteArg(source))
  }

  const profile = scan.profile.trim()
  if (profile && profile.toLowerCase() !== "imported") parts.push("--profile", quoteArg(profile))

  return parts.join(" ")
}

function tomlString(value: string): string {
  let out = '"'
  for (const ch of value) {
    const code = ch.codePointAt(0) ?? 0
    if (ch === "\\") out += "\\\\"
    else if (ch === '"') out += '\\"'
    else if (ch === "\b") out += "\\b"
    else if (ch === "\t") out += "\\t"
    else if (ch === "\n") out += "\\n"
    else if (ch === "\f") out += "\\f"
    else if (ch === "\r") out += "\\r"
    else if (code < 0x20 || code === 0x7f) out += `\\u${code.toString(16).padStart(4, "0")}`
    else out += ch
  }
  return out + '"'
}

function tomlArray(values: string[]): string {
  return `[${values.map(tomlString).join(", ")}]`
}

function tomlKey(name: string): string {
  // config_file.py accepts any tool-registry name; quote names with hyphens (e.g. "osv-scanner") or other non-bare chars.
  return BARE_TOML_KEY.test(name) ? name : tomlString(name)
}

/** Build a valid, allowlisted `.scanseal.toml` document. Never emits targets, credentials, auth, or authorization. */
export function buildTomlConfig(form: ScanForm, tools: ToolInfo[], options?: TomlConfigOptions): string {
  const rawProfile = form.profile.trim().toLowerCase()
  const profile = PROFILE_VALUES.has(rawProfile) ? rawProfile : "standard"
  const rawFailOn = (options?.failOn ?? "high").trim().toLowerCase()
  const failOn = FAIL_ON_VALUES.has(rawFailOn) ? rawFailOn : "high"

  const lines: string[] = [
    "version = 1",
    `profile = ${tomlString(profile)}`,
    `fail_on = ${tomlString(failOn)}`,
    `licenses = ${form.licenses ? "true" : "false"}`,
  ]

  const scope = cleanList(form.scope)
  if (scope.length) lines.push(`scope = ${tomlArray(scope)}`)

  const excludePaths = cleanList(options?.excludePaths ?? [])
  if (excludePaths.length) lines.push(`exclude_paths = ${tomlArray(excludePaths)}`)

  const overrides = toolOverrides(form, tools)
  if (overrides.length) {
    lines.push("", "[tools]")
    for (const t of overrides) lines.push(`${tomlKey(t.name)} = ${t.on ? "true" : "false"}`)
  }

  return lines.join("\n") + "\n"
}
