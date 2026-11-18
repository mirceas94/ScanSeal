import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

export type Level = "danger" | "warn" | "caution" | "notice" | "safe" | "info"

// Ink on the sheet inside a ruled box: the grade colour is the word, the mark and the rule, never a fill.
const INK: Record<Level, string> = {
  danger: "text-danger-ink",
  warn: "text-warn-ink",
  caution: "text-caution-ink",
  notice: "text-notice-ink",
  safe: "text-safe-ink",
  info: "text-info-ink",
}

/** Signal word in a ruled box: triangle mark, always text + shape + colour. */
export function SignalBand({ level, word, children, className }: { level: Level; word: string; children?: ReactNode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-x-3 gap-y-1 border-2 border-current bg-panel px-4 py-2.5", INK[level], className)}>
      <svg viewBox="0 0 32 28" className="size-5 shrink-0" aria-hidden="true">
        <path
          fill="currentColor"
          fillRule="evenodd"
          d="M16 1 31 27H1Z M14.5 10h3v8h-3Z M14.5 20h3v3h-3Z"
        />
      </svg>
      <span className="whitespace-nowrap text-label font-black uppercase tracking-[0.08em]">{word}</span>
      {children && <span className="min-w-0 flex-[1_1_12rem] font-semibold text-paper">{children}</span>}
    </div>
  )
}
