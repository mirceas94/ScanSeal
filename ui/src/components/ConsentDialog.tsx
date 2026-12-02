import { useState } from "react"
import { SignalBand } from "@/components/SignalBand"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog"
import type { Consent, ToolInfo } from "@/lib/scan"

interface Props {
  open: boolean
  onOpenChange: (open: boolean) => void
  consent: Consent
  activeTools: ToolInfo[]
  busy: boolean
  onConfirm: (authorized: boolean) => void
}

export function ConsentDialog(props: Props) {
  return (
    <Dialog open={props.open} onOpenChange={props.onOpenChange}>
      <DialogContent>{props.open && <Body {...props} />}</DialogContent>
    </Dialog>
  )
}

function Body({ onOpenChange, consent, activeTools, busy, onConfirm }: Props) {
  const [ack, setAck] = useState(false)
  const { host, loopback } = consent
  const where = loopback ? `${host} on this computer` : host
  const canStart = !busy && (!consent.needsAuthorization || ack)

  return (
    <>
      <div className="px-5 pb-3 pt-5">
        <DialogTitle>Confirm active scan</DialogTitle>
        <DialogDescription className="mt-1">Review what will run against {where}.</DialogDescription>
      </div>

      <div className="grid gap-3 px-5 pb-4">
        {consent.active && (
          <div className="grid gap-2">
            <SignalBand level="caution" word="Active scan" />
            <p className="text-label text-paper">
              Sends attack traffic to <code className="rounded bg-well px-1.5 py-0.5 text-primary-ink">{where}</code>: crawling, port scans, and injection tests. It can slow the app down, fill logs, and trigger alerts.
            </p>
            {activeTools.length > 0 && (
              <p className="text-label text-mute">Active tools: {activeTools.map((t) => t.title).join(", ")}.</p>
            )}
          </div>
        )}

        {consent.sqlmap && (
          <div className="grid gap-2">
            <SignalBand level="warn" word="SQLMap" />
            <p className="text-label text-paper">
              SQLMap tests SQL injection against <code className="rounded bg-well px-1.5 py-0.5 text-primary-ink">{where}</code>. Even at risk level 1, it can write test rows or lock tables. Never point it at a production database.
            </p>
          </div>
        )}
      </div>

      {consent.needsAuthorization && (
        <label className="flex cursor-pointer items-start gap-3 border-t border-line bg-well/40 px-5 py-4">
          <Checkbox checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1" />
          <span className="font-semibold text-paper">
            I own <code className="rounded bg-surface px-1.5 py-0.5 text-primary-ink">{host}</code> or have written permission to test it.
          </span>
        </label>
      )}

      <div className="flex justify-end gap-2 border-t border-line bg-well/50 px-5 py-3.5">
        <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
          Cancel
        </Button>
        <Button onClick={() => onConfirm(consent.needsAuthorization && ack)} disabled={!canStart}>
          {busy ? "Starting…" : "Start scan"}
        </Button>
      </div>
    </>
  )
}
