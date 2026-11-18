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
    <div className="mx-auto mt-24 w-full max-w-md px-6">
      <h1 className="text-verdict font-extrabold">{offline ? "The local API is not reachable" : "Connect to the local API"}</h1>
      <p className="mt-3 text-mute">
        {offline
          ? "Start it with the command below, then this screen reconnects by itself."
          : "Start the API, then paste the token it prints. The token lasts until you close this tab."}
      </p>
      <p className="mt-3">
        <code className="rounded-sm border border-line bg-panel px-2 py-1">python -m backend</code>
      </p>
      <form onSubmit={submit} className="mt-6 flex flex-col gap-2">
        <label htmlFor="token" className="text-label font-extrabold uppercase tracking-wider text-mute">
          API token
        </label>
        <Input
          id="token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(e) => setToken(e.target.value)}
          aria-invalid={rejected}
          aria-describedby={rejected ? "token-error" : undefined}
        />
        {rejected && (
          <p id="token-error" role="alert" className="text-label text-danger-ink">
            That token was not accepted. Copy it again from the API's output.
          </p>
        )}
        <Button type="submit" disabled={busy || !token.trim()} className="mt-2 self-start">
          {busy ? "Connecting" : "Connect"}
        </Button>
      </form>
    </div>
  )
}
