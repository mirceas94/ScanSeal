import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { Field } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { api } from "@/lib/api"
import { cn } from "@/lib/utils"

type Provider = "openrouter" | "custom"
interface AIConfig {
  provider: Provider
  base_url: string
  model: string
  key_set: boolean
  presets: Record<string, string>
}

const PROVIDERS: { id: Provider; label: string }[] = [
  { id: "openrouter", label: "OpenRouter" },
  { id: "custom", label: "Custom" },
]
const msg = (e: unknown) => (e instanceof Error && e.message ? e.message : "The local API did not answer.")

/** Settings for the optional AI help (plan 7.2a). The key goes to Windows Credential Manager and never comes back. */
export function AISection() {
  const [cfg, setCfg] = useState<AIConfig | null>(null)
  const [provider, setProvider] = useState<Provider>("openrouter")
  const [baseUrl, setBaseUrl] = useState("")
  const [model, setModel] = useState("")
  const [key, setKey] = useState("")
  const [busy, setBusy] = useState(false)
  const [note, setNote] = useState<{ ok: boolean; text: string } | null>(null)

  const take = (c: AIConfig) => {
    setCfg(c)
    setProvider(c.provider)
    setBaseUrl(c.provider === "custom" ? c.base_url : "")
    setModel(c.model)
    setKey("")
  }
  useEffect(() => {
    api<AIConfig>("/api/ai/config").then(take, (e) => setNote({ ok: false, text: msg(e) }))
  }, [])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setNote(null)
    try {
      await fn()
    } catch (e) {
      setNote({ ok: false, text: msg(e) })
    } finally {
      setBusy(false)
    }
  }
  const save = (clear_key = false) =>
    run(async () => {
      const c = await api<AIConfig>("/api/ai/config", {
        method: "PUT",
        body: JSON.stringify({ provider, base_url: baseUrl, model, api_key: key || null, clear_key }),
      })
      take(c)
      setNote({ ok: true, text: clear_key ? "Key removed." : "Saved." })
    })
  const test = () =>
    run(async () => {
      const r = await api<{ ok: boolean; message: string }>("/api/ai/test", { method: "POST" })
      setNote({ ok: true, text: r.message })
    })

  // the saved key belongs to the saved host: a changed provider or address needs its own key
  const sameHost = cfg !== null && provider === cfg.provider && (provider === "openrouter" || baseUrl.replace(/\/+$/, "") === cfg.base_url)
  const keySaved = sameHost && cfg.key_set
  const changed = cfg !== null && (!sameHost || model !== cfg.model || key !== "")

  return (
    <section aria-labelledby="ai" className="sheet grid gap-4 p-5">
      <div className="grid gap-1">
        <h2 id="ai" className="caps">
          AI help
        </h2>
        <p className="text-label text-mute">
          Optional, off until you set it up. "Explain with AI" on a finding sends its text (never its evidence) to the provider you pick
          here, after you have seen that text once for each provider. Test connection sends one short request with no finding data.
        </p>
      </div>

      <div role="group" aria-label="Provider" className="flex flex-wrap gap-2">
        {PROVIDERS.map((p) => (
          <button
            key={p.id}
            type="button"
            aria-pressed={provider === p.id}
            onClick={() => setProvider(p.id)}
            className={cn(
              "h-9 rounded-md border px-4 text-label font-semibold transition-colors",
              provider === p.id ? "border-paper bg-select" : "border-line text-mute hover:border-mute",
            )}
          >
            {p.label}
          </button>
        ))}
      </div>

      {provider === "custom" ? (
        <Field
          label="Address (OpenAI-compatible base URL)"
          htmlFor="ai-url"
          hint="For example https://gateway.example/v1. A gateway sees every prompt and the key: use one you trust. http:// only for a server on this computer."
        >
          <Input id="ai-url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://…/v1" spellCheck={false} aria-describedby="ai-url-msg" />
        </Field>
      ) : (
        <p className="text-label text-mute">
          Address: <span className="font-mono">{cfg?.presets.openrouter ?? "https://openrouter.ai/api/v1"}</span>
        </p>
      )}

      <Field label="Model" htmlFor="ai-model" hint="The provider's model id, for example openai/gpt-4o-mini on OpenRouter.">
        <Input id="ai-model" value={model} onChange={(e) => setModel(e.target.value)} spellCheck={false} aria-describedby="ai-model-msg" />
      </Field>

      <Field
        label="API key"
        htmlFor="ai-key"
        hint={keySaved ? "A key is saved for this provider (in Windows Credential Manager). Type a new one to replace it." : "Stored in Windows Credential Manager, never shown again."}
      >
        <Input
          id="ai-key"
          type="password"
          autoComplete="off"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder={keySaved ? "••••••••  (saved)" : ""}
          aria-describedby="ai-key-msg"
        />
      </Field>

      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" disabled={busy || !cfg || !changed} onClick={() => save()}>
          Save
        </Button>
        <Button variant="secondary" size="sm" disabled={busy || changed || !cfg?.key_set || !cfg?.model} onClick={test}>
          Test connection
        </Button>
        {keySaved && (
          <Button variant="ghost" size="sm" disabled={busy} onClick={() => save(true)}>
            Remove key
          </Button>
        )}
      </div>
      <p role="status" className={cn("text-label", note?.ok ? "text-paper" : "text-danger-ink")}>
        {note?.text ?? ""}
      </p>
    </section>
  )
}
