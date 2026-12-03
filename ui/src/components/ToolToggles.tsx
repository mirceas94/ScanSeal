import { Wrench } from "lucide-react"
import { Link } from "react-router-dom"
import { Tag } from "@/components/Tag"
import { Checkbox } from "@/components/ui/checkbox"
import { defaultOn, toolOn, type ScanForm, type ToolInfo } from "@/lib/scan"

const GROUPS: { phase: ToolInfo["phase"]; title: string }[] = [
  { phase: "network", title: "Network" },
  { phase: "sast", title: "Source code" },
  { phase: "dependency", title: "Dependencies" },
  { phase: "dast", title: "Web app" },
]

export function toolSummary(tools: ToolInfo[], form: ScanForm) {
  const scan = tools.filter((t) => t.in_scan)
  const installed = scan.filter((t) => t.installed)
  const on = installed.filter((t) => toolOn(t, form))
  const notInstalled = scan.filter((t) => !t.installed)
  const missingInProfile = notInstalled.filter((t) => defaultOn(t, form.profile))
  return {
    on: on.length,
    total: installed.length,
    missingInProfile: missingInProfile.length,
    notInstalled: notInstalled.length,
  }
}

export function ToolToggles({ tools, form, onToggle }: { tools: ToolInfo[]; form: ScanForm; onToggle: (t: ToolInfo, on: boolean) => void }) {
  const scanTools = tools.filter((t) => t.in_scan)
  const installed = scanTools.filter((t) => t.installed)
  const notInstalled = scanTools.filter((t) => !t.installed)
  const missingInProfile = notInstalled.filter((t) => defaultOn(t, form.profile))

  return (
    <div className="flex flex-col gap-5">
      {installed.length === 0 ? (
        <div className="well px-4 py-3 text-label text-mute">
          No scanners are installed yet.{" "}
          <Link to="/tools" className="font-semibold text-primary-ink underline">
            Install scanners in Tools →
          </Link>
        </div>
      ) : (
        GROUPS.map(({ phase, title }) => {
          const rows = installed.filter((t) => t.phase === phase)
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
                      </div>
                      <div className="flex shrink-0 flex-wrap justify-end gap-1.5">
                        {t.active && <Tag tone="caution">Active</Tag>}
                        {t.opt_in && <Tag tone="warn">Opt-in</Tag>}
                        {!t.switchable && <Tag>Always on</Tag>}
                      </div>
                    </li>
                  )
                })}
              </ul>
            </section>
          )
        })
      )}

      {notInstalled.length > 0 && (
        <div className="well grid gap-1.5 px-3.5 py-2.5 text-label">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-mute">
              <strong className="text-paper">{notInstalled.length}</strong>{" "}
              {notInstalled.length === 1 ? "scanner" : "scanners"} not installed:{" "}
              <span className="font-mono text-[11.5px] text-paper/85">
                {notInstalled.map((t) => t.title).join(", ")}
              </span>
            </span>
            <Link to="/tools" className="inline-flex shrink-0 items-center gap-1 font-semibold text-primary-ink hover:underline">
              <Wrench className="size-3" aria-hidden="true" />
              Install in Tools →
            </Link>
          </div>
          {missingInProfile.length > 0 && (
            <p className="text-[11.5px] text-caution-ink">
              The <span className="capitalize font-semibold">{form.profile}</span> profile expects{" "}
              {missingInProfile.map((t) => t.title).join(", ")}, so the scan seal will be Incomplete until installed.
            </p>
          )}
        </div>
      )}
    </div>
  )
}
