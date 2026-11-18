// Severity -> look, shared by Scan and Results. Class names stay literal so Tailwind sees them.
import type { Level } from "@/components/SignalBand"
import type { Severity } from "@/lib/live"

export const SEV_LEVEL: Record<Severity, Level> = { Critical: "danger", High: "warn", Medium: "caution", Low: "notice", Info: "info" }
export const SEV_WORD: Record<Severity, string> = { Critical: "Danger", High: "Warning", Medium: "Caution", Low: "Notice", Info: "Info" }
export const SEV_FILL: Record<Severity, string> = {
  Critical: "bg-danger text-danger-fg",
  High: "bg-warn text-warn-fg",
  Medium: "bg-caution text-caution-fg",
  Low: "bg-notice text-notice-fg",
  Info: "bg-info text-info-fg",
}
export const SEV_INK: Record<Severity, string> = {
  Critical: "text-danger-ink", High: "text-warn-ink", Medium: "text-caution-ink", Low: "text-notice-ink", Info: "text-info-ink",
}
