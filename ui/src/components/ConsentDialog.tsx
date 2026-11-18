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
  // The inner part is keyed on `open`, so the checkbox starts unticked every time.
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
        <DialogTitle>Before this scan starts</DialogTitle>
        <DialogDescription className="mt-1">Check what it will do to {where}.</DialogDescription>
      </div>

      {consent.active && (
        <div>
          <SignalBand level="caution" word="Active scan" />
          <div className="px-5 py-3">
            <p>
              Sends attack traffic to <code>{where}</code>: crawling, port scans and injection tests. It can slow the app down, fill its logs and trigger alerts.
            </p>
            {activeTools.length > 0 && (
              <p className="mt-2 text-mute">Tools that send traffic: {activeTools.map((t) => t.title).join(", ")}.</p>
            )}
          </div>
        </div>
      )}

      {consent.sqlmap && (
        <div>
          <SignalBand level="warn" word="SQLMap" />
          <div className="px-5 py-3">
            <p>
              SQLMap tries to inject SQL into <code>{where}</code>. It runs at risk level 1 and only detects, but it can still write test rows or lock tables. Do not point it at a production database.
            </p>
          </div>
        </div>
      )}

      {consent.needsAuthorization && (
        <label className="flex cursor-pointer items-start gap-3 border-t border-line px-5 py-4">
          <Checkbox checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1" />
          <span className="font-semibold">
            I own <code>{host}</code> or have written permission to test it.
          </span>
        </label>
      )}

      <div className="flex justify-end gap-2 border-t border-line px-5 py-4">
        <Button variant="secondary" onClick={() => onOpenChange(false)} disabled={busy}>
          Cancel
        </Button>
        <Button onClick={() => onConfirm(consent.needsAuthorization && ack)} disabled={!canStart}>
          {busy ? "Starting" : "Start scan"}
        </Button>
      </div>
    </>
  )
}
