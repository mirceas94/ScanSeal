import { Check } from "lucide-react"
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
              "relative flex cursor-pointer flex-col gap-2 border-2 p-4 has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-focus",
              selected ? "border-paper bg-select" : "border-line bg-panel hover:border-mute",
            )}
          >
            <input type="radio" name="profile" value={p.id} checked={selected} onChange={() => onChange(p.id)} className="sr-only" />
            <span className="flex items-center gap-2">
              <span className="text-title font-extrabold capitalize">{p.id}</span>
              {p.active ? <Tag tone="caution">Active</Tag> : <Tag>Passive</Tag>}
              {selected && <Check className="ml-auto size-5" aria-label="Selected" />}
            </span>
            <span className="text-mute">{describe(p.label)}</span>
            <span className="mt-auto font-semibold first-letter:uppercase">{timeEstimate(p.label) || "Duration varies"}</span>
          </label>
        )
      })}
    </div>
  )
}
