import { Tag } from "@/components/Tag"
import { Checkbox } from "@/components/ui/checkbox"
import { toolOn, type ScanForm, type ToolInfo } from "@/lib/scan"

const GROUPS: { phase: ToolInfo["phase"]; title: string }[] = [
  { phase: "network", title: "Network" },
  { phase: "sast", title: "Source code" },
  { phase: "dependency", title: "Dependencies" },
  { phase: "dast", title: "Web app" },
]

export function toolSummary(tools: ToolInfo[], form: ScanForm) {
  const scan = tools.filter((t) => t.in_scan)
  const on = scan.filter((t) => toolOn(t, form))
  return { on: on.length, total: scan.length, missing: on.filter((t) => !t.installed).length }
}

export function ToolToggles({ tools, form, onToggle }: { tools: ToolInfo[]; form: ScanForm; onToggle: (t: ToolInfo, on: boolean) => void }) {
  return (
    <div className="flex flex-col gap-5">
      {GROUPS.map(({ phase, title }) => {
        const rows = tools.filter((t) => t.in_scan && t.phase === phase)
        if (!rows.length) return null
        return (
          <section key={phase} aria-labelledby={`grp-${phase}`}>
            <h3 id={`grp-${phase}`} className="caps mb-2">
              {title}
            </h3>
            <ul className="well divide-y divide-line overflow-hidden">
              {rows.map((t) => {
                const on = toolOn(t, form)
                return (
                  <li key={t.name} className="flex items-start gap-3 px-3.5 py-2.5 transition-colors hover:bg-surface/40">
                    <Checkbox
                      id={`tool-${t.name}`}
                      checked={on}
                      disabled={!t.switchable}
                      onChange={(e) => onToggle(t, e.target.checked)}
                      className="mt-1"
                    />
                    <div className="min-w-0 flex-1">
                      <label htmlFor={`tool-${t.name}`} className="cursor-pointer font-semibold text-paper">
                        {t.title}
                      </label>
                      <span className="text-label text-mute">
                        <span aria-hidden="true" className="mx-1.5 opacity-60">
                          ·
                        </span>
                        {t.purpose}
                      </span>
                      {!t.installed && (
                        <p className="mt-1 text-label text-mute">
                          Not installed{on ? ", so this scan will report it as missing" : ""}.{" "}
                          {t.hint.command ? (
                            <code className="break-all rounded bg-surface px-1.5 py-0.5 text-paper">{t.hint.command}</code>
                          ) : t.hint.url ? (
                            <code className="break-all rounded bg-surface px-1.5 py-0.5 text-paper">{t.hint.url}</code>
                          ) : null}
                        </p>
                      )}
                    </div>
                    <div className="flex shrink-0 flex-wrap justify-end gap-1.5">
                      {t.active && <Tag tone="caution">Active</Tag>}
                      {t.opt_in && <Tag tone="warn">Opt-in</Tag>}
                      {!t.switchable && <Tag>Always on</Tag>}
                      {!t.installed && <Tag tone="warn">Missing</Tag>}
                    </div>
                  </li>
                )
              })}
            </ul>
          </section>
        )
      })}
    </div>
  )
}
