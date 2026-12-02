// Severity -> look, shared by Scan, Results, and History. Class names stay literal so Tailwind sees them.
import type { Level } from "@/components/SignalBand"
import type { Severity } from "@/lib/live"

export const SEV_LEVEL: Record<Severity, Level> = {
  Critical: "danger",
  High: "warn",
  Medium: "caution",
  Low: "notice",
  Info: "info",
}

export const SEV_WORD: Record<Severity, string> = {
  Critical: "Critical",
  High: "High",
  Medium: "Medium",
  Low: "Low",
  Info: "Info",
}

/** Solid severity fill (bars, dots, high-emphasis indicators). */
export const SEV_FILL: Record<Severity, string> = {
  Critical: "bg-danger text-danger-fg",
  High: "bg-warn text-warn-fg",
  Medium: "bg-caution text-caution-fg",
  Low: "bg-notice text-notice-fg",
  Info: "bg-info text-info-fg",
}

/** Tinted semantic severity chip for rows and badges (soft background + crisp 1px border + AA ink). */
export const SEV_SOFT: Record<Severity, string> = {
  Critical: "bg-danger/15 text-danger-ink border border-danger/35",
  High: "bg-warn/15 text-warn-ink border border-warn/35",
  Medium: "bg-caution/15 text-caution-ink border border-caution/35",
  Low: "bg-notice/15 text-notice-ink border border-notice/35",
  Info: "bg-info/15 text-info-ink border border-info/35",
}

/** Proportional bar fill color per severity. */
export const SEV_BAR: Record<Severity, string> = {
  Critical: "bg-danger-ink",
  High: "bg-warn-ink",
  Medium: "bg-caution-ink",
  Low: "bg-notice-ink",
  Info: "bg-info-ink",
}

export const SEV_INK: Record<Severity, string> = {
  Critical: "text-danger-ink",
  High: "text-warn-ink",
  Medium: "text-caution-ink",
  Low: "text-notice-ink",
  Info: "text-info-ink",
}
