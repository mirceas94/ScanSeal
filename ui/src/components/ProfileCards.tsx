import { Check, Clock } from "lucide-react"
import { Tag } from "@/components/Tag"
import { timeEstimate, type ProfileInfo } from "@/lib/scan"
import { cn } from "@/lib/utils"

const describe = (label: string) =>
  label.split(" - ").slice(1).join(" - ").replace(/\s*\([^)]*\)\s*$/, "")

export function ProfileCards({ profiles, value, onChange }: { profiles: ProfileInfo[]; value: string; onChange: (id: string) => void }) {
  return (
    <div role="radiogroup" aria-label="Scan profile" className="@container grid gap-3 @md:grid-cols-3">
      {profiles.map((p) => {
        const selected = p.id === value
        return (
          <label
            key={p.id}
            className={cn(
              "relative flex cursor-pointer flex-col gap-2.5 rounded-lg border p-4 transition-all duration-150 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-focus",
              selected
                ? "border-primary bg-select shadow-[inset_0_0_0_1px_var(--primary)]"
                : "border-line-strong bg-well/70 hover:border-field hover:bg-surface/60",
            )}
          >
            <input type="radio" name="profile" value={p.id} checked={selected} onChange={() => onChange(p.id)} className="sr-only" />
            <span className="flex items-center gap-2">
              <span className="text-title font-bold capitalize text-paper">{p.id}</span>
              {p.active ? <Tag tone="caution">Active</Tag> : <Tag tone="safe">Passive</Tag>}
              {selected && (
                <span className="ml-auto grid size-5 place-items-center rounded-full bg-primary text-primary-foreground" aria-label="Selected">
                  <Check className="size-3.5" aria-hidden="true" />
                </span>
              )}
            </span>
            <span className="text-label text-mute">{describe(p.label)}</span>
            <span className="mt-auto flex items-center gap-1.5 pt-1 text-label font-semibold text-paper">
              <Clock className="size-3.5 text-mute" aria-hidden="true" />
              <span className="first-letter:uppercase">{timeEstimate(p.label) || "Duration varies"}</span>
            </span>
          </label>
        )
      })}
    </div>
  )
}
