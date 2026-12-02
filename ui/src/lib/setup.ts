// First-run setup model: which missing tools can be installed with one click and which need a manual step.
// Pure (type-only imports), so `npm --prefix ui test` runs it with Node's type stripping.
import type { ToolInfo } from "@/lib/scan"

export interface SetupItem {
  target: string // what the install endpoint is asked for; the server maps it to a fixed package id
  title: string
  purpose: string
  command: string // shown before anything runs
  optIn: boolean // off unless the user picks it
}

export interface SetupPlan {
  install: SetupItem[]
  manual: ToolInfo[] // missing, but this computer has no one-click way (no winget): the hint says what to do
}

/** Missing scan tools split into one-click installs and manual ones. Two tools that share a target install once. */
export function planSetup(tools: ToolInfo[]): SetupPlan {
  const install: SetupItem[] = []
  const manual: ToolInfo[] = []
  const seen = new Set<string>()
  for (const t of tools) {
    if (!t.in_scan || t.installed) continue
    const target = t.hint.target ?? "" // winget, or a pip tool the installed app puts in its own venv
    if (!target) manual.push(t)
    else if (!seen.has(target)) {
      seen.add(target)
      install.push({ target, title: target === "java" ? "Java (ZAP needs it)" : t.title || t.name, purpose: t.purpose, command: t.hint.command ?? "", optIn: t.opt_in })
    }
  }
  return { install, manual }
}

/** Show the setup screen on first run: a scan tool that runs by default is missing and there is something to do about it
 * here (a one-click install or a command to run). Opt-in tools never trigger it, and neither does a tool that is only a
 * download page (Nuclei, httpx, TruffleHog, Dalfox): nothing can be done from this screen, so a PC with everything
 * installable installed goes straight to New scan. */
export function needsSetup(tools: ToolInfo[]): boolean {
  return tools.some((t) => t.in_scan && !t.installed && !t.opt_in && Boolean(t.hint.command))
}

/** Items that start checked: everything except opt-in tools. */
export const defaultPicks = (plan: SetupPlan): string[] => plan.install.filter((i) => !i.optIn).map((i) => i.target)

const SKIP_KEY = "sa-setup-skipped"

export function setupSkipped(): boolean {
  try {
    return localStorage.getItem(SKIP_KEY) === "1"
  } catch {
    return false
  }
}

export function skipSetup(): void {
  try {
    localStorage.setItem(SKIP_KEY, "1")
  } catch {
    // private window or blocked storage: the screen shows again next launch, which is harmless
  }
}

export function resetSetup(): void {
  try {
    localStorage.removeItem(SKIP_KEY)
  } catch {
    // ignore storage restrictions
  }
}
