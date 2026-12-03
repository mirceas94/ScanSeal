// Local UI preferences stored in localStorage: default scan profile, default Trivy license notes,
// and sidebar layout. Pure-safe so `npm --prefix ui test` can exercise every helper under Node.

export type DefaultProfile = "quick" | "standard" | "deep"

export const RAIL_KEY = "sa.rail.collapsed"
export const PROFILE_KEY = "sa.default.profile"
export const LICENSES_KEY = "sa.default.licenses"
export const NOTIFY_KEY = "sa.notify.done"
const PREFS_EVENT = "sa-prefs"

interface StorageLike {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
}

function getStore(storage?: StorageLike): StorageLike | null {
  if (storage) return storage
  try {
    return typeof localStorage !== "undefined" ? localStorage : null
  } catch {
    return null
  }
}

function notify(): void {
  if (typeof window !== "undefined" && typeof window.dispatchEvent === "function") {
    window.dispatchEvent(new Event(PREFS_EVENT))
  }
}

export function getRailCollapsed(storage?: StorageLike): boolean {
  try {
    return getStore(storage)?.getItem(RAIL_KEY) === "1"
  } catch {
    return false
  }
}

export function setRailCollapsed(collapsed: boolean, storage?: StorageLike): void {
  try {
    getStore(storage)?.setItem(RAIL_KEY, collapsed ? "1" : "0")
  } catch {
    /* blocked storage */
  }
  notify()
}

export function getDefaultProfile(storage?: StorageLike): DefaultProfile {
  try {
    const v = getStore(storage)?.getItem(PROFILE_KEY)
    if (v === "quick" || v === "standard" || v === "deep") return v
    return "standard"
  } catch {
    return "standard"
  }
}

export function setDefaultProfile(profile: DefaultProfile, storage?: StorageLike): void {
  try {
    getStore(storage)?.setItem(PROFILE_KEY, profile)
  } catch {
    /* blocked storage */
  }
  notify()
}

export function getDefaultLicenses(storage?: StorageLike): boolean {
  try {
    return getStore(storage)?.getItem(LICENSES_KEY) === "1"
  } catch {
    return false
  }
}

export function setDefaultLicenses(enabled: boolean, storage?: StorageLike): void {
  try {
    getStore(storage)?.setItem(LICENSES_KEY, enabled ? "1" : "0")
  } catch {
    /* blocked storage */
  }
  notify()
}

/** On unless turned off: a toast, taskbar flash, and sound when a scan ends while the window is in the background. */
export function getNotifyDone(storage?: StorageLike): boolean {
  try {
    return getStore(storage)?.getItem(NOTIFY_KEY) !== "0"
  } catch {
    return true
  }
}

export function setNotifyDone(enabled: boolean, storage?: StorageLike): void {
  try {
    getStore(storage)?.setItem(NOTIFY_KEY, enabled ? "1" : "0")
  } catch {
    /* blocked storage */
  }
  notify()
}

/** Subscribes to preference updates across Settings, App, and Rail. */
export function onPrefs(cb: () => void): () => void {
  if (typeof window === "undefined") return () => undefined
  window.addEventListener(PREFS_EVENT, cb)
  return () => window.removeEventListener(PREFS_EVENT, cb)
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B"
  const units = ["B", "KB", "MB", "GB"]
  let value = bytes
  let idx = 0
  while (value >= 1024 && idx < units.length - 1) {
    value /= 1024
    idx += 1
  }
  return idx === 0 ? `${Math.round(value)} B` : `${value.toFixed(value >= 10 ? 1 : 2)} ${units[idx]}`
}

export interface DiagnosticsInput {
  version: string
  packaged: boolean
  os: string
  python: string
  installedTools: number
  totalTools: number
}

/** Plain-text diagnostics summary for bug reports: never includes API tokens, keys, paths, or scan targets. */
export function buildDiagnostics(info: DiagnosticsInput): string {
  const lines = [
    `ScanSeal v${info.version}`,
    `Runtime: ${info.packaged ? "Packaged desktop" : "Source run"}`,
    `OS: ${info.os || "Unknown"}`,
    `Python: ${info.python || "Unknown"}`,
    `Scanners: ${info.installedTools} of ${info.totalTools} installed`,
  ]
  return lines.join("\n")
}
