// Client for the local API (backend/server.py). The token comes from the app wrapper (window.__SA_TOKEN__) or,
// in development, from the Connect panel; it lives in sessionStorage for the tab and is never put in a URL.

declare global {
  interface Window {
    __SA_TOKEN__?: string
    /** Present only inside the desktop window (backend/desktop.py): native dialogs a browser tab does not have. */
    pywebview?: { api?: { pick_folder?: () => Promise<string | null>; save_file?: (name: string, dataB64: string) => Promise<boolean>; notify_done?: (title?: string, body?: string, scan?: number) => Promise<void> } }
  }
}

export class ApiError extends Error {
  status: number
  errors: { field: string; message: string }[]
  constructor(status: number, message: string, errors: { field: string; message: string }[] = []) {
    super(message)
    this.status = status
    this.errors = errors
  }
}

const KEY = "sa-token"

export function getToken(): string {
  if (window.__SA_TOKEN__) return window.__SA_TOKEN__
  try {
    return sessionStorage.getItem(KEY) ?? ""
  } catch {
    return ""
  }
}

export function setToken(token: string): void {
  try {
    sessionStorage.setItem(KEY, token)
  } catch {
    /* storage can be blocked; the token then lasts until reload */
  }
  window.__SA_TOKEN__ = token
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...init.headers, Authorization: `Bearer ${getToken()}` },
  })
  if (!res.ok) {
    let detail = res.statusText
    let errors: { field: string; message: string }[] = []
    try {
      const body = await res.json()
      if (typeof body.detail === "string") detail = body.detail
      if (Array.isArray(body.errors)) errors = body.errors
    } catch {
      /* not JSON */
    }
    throw new ApiError(res.status, detail, errors)
  }
  return res
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  const res = await request(path, init)
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T)
}

/** A file from the API (reports): the routes need the bearer token, so a plain link cannot fetch them. */
export async function apiFile(path: string): Promise<{ blob: Blob; disposition: string | null }> {
  const res = await request(path)
  return { blob: await res.blob(), disposition: res.headers.get("Content-Disposition") }
}

function toBase64(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(String(r.result).split(",")[1] ?? "")
    r.onerror = () => reject(r.error ?? new Error("The file could not be read."))
    r.readAsDataURL(blob)
  })
}

/** Saves a file: through the desktop window's Save dialog when there is one (a webview may ignore a blob link),
 *  otherwise through a temporary link. Resolves false when the user cancels the dialog. */
export async function saveBlob(blob: Blob, name: string): Promise<boolean> {
  const save = window.pywebview?.api?.save_file
  if (save) return save(name, await toBase64(blob))
  linkDownload(blob, name)
  return true
}

function linkDownload(blob: Blob, name: string): void {
  const url = URL.createObjectURL(blob)
  const a = document.createElement("a")
  a.href = url
  a.download = name
  a.rel = "noopener"
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10000)
}

export interface ScanStatus {
  id: string
  state: "running" | "complete" | "cancelled" | "failed"
  error: string
  history_id: number | null
  overall: number
  phase: string
  message: string
  eta_seconds: number | null
  elapsed: number
  findings: number
  counts: Record<string, number>
}
