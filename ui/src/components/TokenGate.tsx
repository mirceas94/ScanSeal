import { ShieldAlert, Terminal } from "lucide-react"
import { useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { useConnection } from "@/lib/connection"

/** Development fallback: the app wrapper normally injects the token; here it is pasted once per tab. */
export function TokenGate() {
  const { link, connect } = useConnection()
  const [token, setToken] = useState("")
  const [busy, setBusy] = useState(false)
  const [rejected, setRejected] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setBusy(true)
    setRejected(!(await connect(token)))
    setBusy(false)
  }

  const offline = link === "offline"
  return (
    <div className="mx-auto flex min-h-full w-full max-w-lg items-center px-6 py-12">
      <div className="sheet w-full p-6 sm:p-7">
        <div className="mb-4 inline-flex size-10 items-center justify-center rounded-lg border border-primary/35 bg-primary/15 text-primary-ink">
          {offline ? <ShieldAlert className="size-5" aria-hidden="true" /> : <Terminal className="size-5" aria-hidden="true" />}
        </div>
        <h1 className="text-verdict font-bold tracking-[-0.02em] text-paper">
          {offline ? "The local API is not reachable" : "Connect to the local API"}
        </h1>
        <p className="mt-2 text-mute">
          {offline
            ? "Start it with the command below, then this screen reconnects by itself."
            : "Start the API, then paste the token it prints. The token lasts until you close this tab."}
        </p>
        <div className="well mt-4 px-3.5 py-2.5">
          <code className="text-primary-ink">python -m backend</code>
        </div>
        <form onSubmit={submit} className="mt-5 flex flex-col gap-2.5">
          <label htmlFor="token" className="caps">
            API token
          </label>
          <Input
            id="token"
            type="password"
            autoComplete="off"
            spellCheck={false}
            placeholder="Paste local session token…"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            aria-invalid={rejected}
            aria-describedby={rejected ? "token-error" : undefined}
          />
          {rejected && (
            <p id="token-error" role="alert" className="text-label font-medium text-danger-ink">
              That token was not accepted. Copy it again from the API's output.
            </p>
          )}
          <Button type="submit" disabled={busy || !token.trim()} className="mt-2 self-start">
            {busy ? "Connecting…" : "Connect"}
          </Button>
        </form>
      </div>
    </div>
  )
}
