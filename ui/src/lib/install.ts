import { api } from "@/lib/api"

/** One tool in a batch install (first-run setup). */
export interface QueueItem {
  tool: string
  state: "waiting" | "running" | "done" | "failed"
  output: string
  note?: string // a plain remark on a "done" item, e.g. winget has no newer package yet
}

/** State of the one winget install, or batch of installs, the local API may be running (backend/installer.py). */
export interface InstallState {
  state: "idle" | "running" | "done" | "failed"
  tool?: string
  output?: string
  returncode?: number | null
  queue?: QueueItem[] // only for a batch
}

export const startInstall = (tool: string) => api<InstallState>(`/api/tools/${encodeURIComponent(tool)}/install`, { method: "POST" })
export const startInstallMany = (tools: string[]) => api<InstallState>("/api/tools/install", { method: "POST", body: JSON.stringify({ tools }) })
/** Updates installed tools: winget, or pip in the app's own venv (backend/installer.py, upgrade mode). Refused while a scan runs. */
export const startUpgrade = (tools: string[]) => api<InstallState>("/api/tools/upgrade", { method: "POST", body: JSON.stringify({ tools }) })
export const getInstall =() => api<InstallState>("/api/tools/install")

/** What Remove would delete (backend/uninstall.py): the app's own folder for the tool, and the data folders it made. */
export interface RemovePlan {
  tool: string
  folder: string // the app's own folder for a download or pip tool; "" for a winget tool
  packages: { id: string; title: string }[] // a winget tool: what Windows will uninstall
  elevated: boolean // Windows asks for permission once
  notes: string[] // e.g. a package that stays because another tool needs it
  data: string[]
}
export const getRemovePlan = (tool: string) => api<RemovePlan>(`/api/tools/${encodeURIComponent(tool)}/remove`)

/** A folder removal answers "done" at once. A winget removal answers "running": ask getRemoveStatus until it ends. */
export interface RemoveState {
  state: "idle" | "running" | "done" | "failed"
  tool?: string
  output?: string
  removed?: string[] // the folder, or the packages Windows uninstalled
  data?: string[] // the tool's data folders, when they were ticked
}
/** Only a yes/no goes to the server for the data folders; it picks every path itself. Refused while a scan or an install runs. */
export const removeTool = (tool: string, deleteData: boolean) =>
  api<RemoveState>(`/api/tools/${encodeURIComponent(tool)}/remove`, { method: "POST", body: JSON.stringify({ delete_data: deleteData }) })
export const getRemoveStatus = () => api<RemoveState>("/api/tools/remove")
