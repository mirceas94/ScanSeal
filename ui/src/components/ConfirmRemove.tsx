import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import { type RemovePlan, getRemovePlan, getRemoveStatus, removeTool } from "@/lib/install"
import type { ToolInfo } from "@/lib/scan"

interface Props {
  tool: ToolInfo | null
  onCancel: () => void
  onDone: (tool: ToolInfo, dataRemoved: string[], note: string) => void
}

/** Asks the server what a removal would delete and lists exactly that, so the person confirms real paths, not a promise. */
export function ConfirmRemove({ tool, onCancel, onDone }: Props) {
  const [plan, setPlan] = useState<RemovePlan | null>(null)
  const [alsoData, setAlsoData] = useState(false)
  const [working, setWorking] = useState(false)
  const [error, setError] = useState("")

  useEffect(() => {
    setPlan(null)
    setAlsoData(false)
    setError("")
    if (!tool) return
    let live = true
    getRemovePlan(tool.name).then(
      (p) => live && setPlan(p),
      (e) => live && setError((e as Error).message),
    )
    return () => {
      live = false
    }
  }, [tool])

  const go = async () => {
    if (!tool) return
    setWorking(true)
    setError("")
    try {
      let s = await removeTool(tool.name, alsoData)
      while (s.state === "running") {
        // a winget removal waits for Windows (and its permission prompt): ask again until it ends
        await new Promise((r) => setTimeout(r, 2000))
        s = await getRemoveStatus()
      }
      if (s.state === "failed") setError(s.output || "The removal did not finish.")
      else onDone(tool, s.data ?? [], s.output ?? "")
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setWorking(false)
    }
  }

  return (
    <Dialog open={tool !== null} onOpenChange={(o) => !o && !working && onCancel()}>
      <DialogContent>
        {tool && (
          <>
            <div className="px-5 pb-3 pt-5">
              <DialogTitle>Remove {tool.title || tool.name}?</DialogTitle>
              <DialogDescription className="mt-1">
                This removes the copy Security Agent installed. A copy you installed yourself is not touched. Your scan history and findings are kept. You can install the tool again from this screen.
              </DialogDescription>
            </div>
            <div className="grid gap-3 px-5 pb-4">
              {plan && (
                <>
                  {plan.folder ? (
                    <div>
                      <p className="text-label text-mute">This folder will be deleted:</p>
                      <code className="mt-1 block rounded-md border border-line bg-panel px-3 py-2 text-label [overflow-wrap:anywhere]">{plan.folder}</code>
                    </div>
                  ) : (
                    <div>
                      <p className="text-label text-mute">Windows will uninstall {plan.packages.length === 1 ? "this package" : "these packages"}:</p>
                      {plan.packages.map((p) => (
                        <code key={p.id} className="mt-1 block rounded-md border border-line bg-panel px-3 py-2 text-label [overflow-wrap:anywhere]">
                          {p.title} ({p.id})
                        </code>
                      ))}
                      {plan.elevated && <p className="mt-2 text-label text-mute">Windows asks for permission once. If you decline, nothing is removed.</p>}
                    </div>
                  )}
                  {plan.notes.map((n) => (
                    <p key={n} className="text-label text-mute">
                      {n}
                    </p>
                  ))}
                  {plan.data.length > 0 && (
                    <label className="flex items-start gap-2">
                      <Checkbox checked={alsoData} onChange={() => setAlsoData((v) => !v)} disabled={working} className="mt-1" />
                      <span className="min-w-0">
                        <span className="font-bold">Also delete this tool's data</span>
                        <span className="block text-label text-mute">Templates, caches and settings. They may be shared with a copy you installed yourself. Left alone unless you tick this.</span>
                        {alsoData && (
                          <span className="mt-1 grid gap-1">
                            {plan.data.map((d) => (
                              <code key={d} className="block rounded-md border border-line bg-panel px-3 py-1 text-label [overflow-wrap:anywhere]">
                                {d}
                              </code>
                            ))}
                          </span>
                        )}
                      </span>
                    </label>
                  )}
                </>
              )}
              {!plan && !error && <p className="text-label text-mute">Looking up what would be deleted.</p>}
              {working && plan && plan.packages.length > 0 && <p role="status" className="text-label text-mute">Removing. This can take a few minutes.</p>}
              {error && (
                <p role="alert" className="font-bold text-paper">
                  {error}
                </p>
              )}
            </div>
            <div className="flex justify-end gap-2 border-t border-line px-5 py-4">
              <Button variant="secondary" onClick={onCancel} disabled={working}>
                Cancel
              </Button>
              <Button onClick={go} disabled={working || !plan}>
                {working ? "Removing" : "Remove"}
              </Button>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  )
}
