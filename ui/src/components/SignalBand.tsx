import { AlertOctagon, AlertTriangle, CheckCircle2, Info } from "lucide-react"
import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

export type Level = "danger" | "warn" | "caution" | "notice" | "safe" | "info"

const STYLE: Record<Level, { box: string; word: string }> = {
  danger: { box: "border-danger/35 bg-danger/10", word: "text-danger-ink" },
  warn: { box: "border-warn/35 bg-warn/10", word: "text-warn-ink" },
  caution: { box: "border-caution/35 bg-caution/10", word: "text-caution-ink" },
  notice: { box: "border-notice/35 bg-notice/10", word: "text-notice-ink" },
  safe: { box: "border-safe/35 bg-safe/10", word: "text-safe-ink" },
  info: { box: "border-line-strong bg-surface/70", word: "text-info-ink" },
}

function LevelIcon({ level }: { level: Level }) {
  const cls = cn("size-4 shrink-0", STYLE[level].word)
  if (level === "danger") return <AlertOctagon className={cls} aria-hidden="true" />
  if (level === "warn" || level === "caution") return <AlertTriangle className={cls} aria-hidden="true" />
  if (level === "safe") return <CheckCircle2 className={cls} aria-hidden="true" />
  return <Info className={cls} aria-hidden="true" />
}

/** High-contrast semantic status banner: icon + status word + message. */
export function SignalBand({ level, word, children, className }: { level: Level; word: string; children?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-x-2.5 gap-y-1 rounded-lg border px-3.5 py-2.5", STYLE[level].box, className)}>
      <LevelIcon level={level} />
      <span className={cn("whitespace-nowrap text-[11.5px] font-extrabold uppercase tracking-[0.07em]", STYLE[level].word)}>{word}</span>
      {children && <span className="min-w-0 flex-[1_1_12rem] font-medium text-paper">{children}</span>}
    </div>
  )
}
