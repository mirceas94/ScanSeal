import { useEffect, useState } from "react"
import { AISection } from "@/components/AISection"
import { applyTheme, getTheme, onTheme, type Theme } from "@/lib/theme"
import { cn } from "@/lib/utils"
import { Page } from "@/pages/Placeholder"

const THEMES: { id: Theme; label: string }[] = [
  { id: "system", label: "System" },
  { id: "dark", label: "Dark" },
  { id: "light", label: "Light" },
]

export default function Settings() {
  const [theme, setTheme] = useState<Theme>(getTheme)
  useEffect(() => onTheme(() => setTheme(getTheme())), [])
  return (
    <Page title="Settings" lead="Theme, AI help and the local API.">
      <div className="grid max-w-xl items-start gap-8 xl:max-w-5xl xl:grid-cols-2">
        <div className="grid gap-8 xl:order-1"><section aria-labelledby="theme" className="sheet grid gap-2 p-5">
          <h2 id="theme" className="caps">
            Theme
          </h2>
          <div role="group" aria-labelledby="theme" className="flex flex-wrap gap-2">
            {THEMES.map((t) => (
              <button
                key={t.id}
                type="button"
                aria-pressed={theme === t.id}
                onClick={() => applyTheme(t.id)}
                className={cn(
                  "h-9 rounded-md border px-4 text-label font-semibold transition-colors",
                  theme === t.id ? "border-paper bg-select" : "border-line text-mute hover:border-mute",
                )}
              >
                {t.label}
              </button>
            ))}
          </div>
          <p className="text-label text-mute">System follows the operating system setting.</p>
        </section>

        <section aria-labelledby="api" className="sheet grid gap-2 p-5">
          <h2 id="api" className="caps">
            Local API
          </h2>
          <p className="text-label text-mute">
            The scanner runs on this computer only, at 127.0.0.1, and every request carries a token made for this run. Nothing is sent to any
            other host, except what you send through AI help above. Scan timeouts and tool paths are fixed by the scan profile for now; they are not editable here.
          </p>
        </section>
        </div>
        <div className="xl:order-2">
          <AISection />
        </div>
      </div>
    </Page>
  )
}
