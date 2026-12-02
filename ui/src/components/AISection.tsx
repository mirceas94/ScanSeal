import { Sparkles } from "lucide-react"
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

  const sameHost = cfg !== null && provider === cfg.provider && (provider === "openrouter" || baseUrl.replace(/\/+$/, "") === cfg.base_url)
  const keySaved = sameHost && cfg.key_set
  const changed = cfg !== null && (!sameHost || model !== cfg.model || key !== "")

  return (
    <section aria-labelledby="ai" className="sheet grid gap-4 p-5">
      <div className="grid gap-1">
        <h2 id="ai" className="flex items-center gap-2 text-title font-bold text-paper">
          <Sparkles className="size-4 text-primary-ink" aria-hidden="true" />
          AI help
        </h2>
        <p className="text-label text-mute">
          Optional and off until configured. “Explain with AI” sends only a finding's summary text (never raw evidence) to your chosen provider after a one-time preview.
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
              "h-9 cursor-pointer rounded-md border px-4 text-label font-semibold transition-colors",
              provider === p.id
                ? "border-primary bg-select text-primary-ink"
                : "border-line-strong bg-surface text-mute hover:border-field hover:text-paper",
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
          hint="For example https://gateway.example/v1. Use http:// only for a server on this computer."
        >
          <Input id="ai-url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://…/v1" spellCheck={false} aria-describedby="ai-url-msg" />
        </Field>
      ) : (
        <div className="well px-3 py-2 text-label text-mute">
          Endpoint: <span className="font-mono text-paper">{cfg?.presets.openrouter ?? "https://openrouter.ai/api/v1"}</span>
        </div>
      )}

      <Field label="Model" htmlFor="ai-model" hint="The provider's model id, for example openai/gpt-4o-mini on OpenRouter.">
        <Input id="ai-model" value={model} onChange={(e) => setModel(e.target.value)} spellCheck={false} aria-describedby="ai-model-msg" />
      </Field>

      <Field
        label="API key"
        htmlFor="ai-key"
        hint={keySaved ? "Saved in Windows Credential Manager. Enter a new key to replace it." : "Stored securely in Windows Credential Manager, never shown again."}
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

      <div className="flex flex-wrap items-center gap-2 pt-1">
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
      {note && (
        <p role="status" className={cn("text-label font-medium", note.ok ? "text-safe-ink" : "text-danger-ink")}>
          {note.text}
        </p>
      )}
    </section>
  )
}
