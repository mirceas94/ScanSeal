import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

const TONE = {
  plain: "border border-line-strong bg-surface text-mute",
  caution: "border border-caution/35 bg-caution/15 text-caution-ink",
  warn: "border border-danger/35 bg-danger/15 text-danger-ink",
  safe: "border border-safe/35 bg-safe/15 text-safe-ink",
  accent: "border border-primary/35 bg-primary/15 text-primary-ink",
} as const

/** Semantic status badge: always a word, never colour alone. */
export function Tag({ tone = "plain", className, children }: { tone?: keyof typeof TONE; className?: string; children: ReactNode }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-sm px-2 py-0.5 text-[11px] font-bold uppercase leading-tight tracking-[0.05em]",
        TONE[tone],
        className,
      )}
    >
      {children}
    </span>
  )
}

const STAMP_INK = {
  danger: { wrap: "text-danger-ink", dot: "bg-danger-ink" },
  safe: { wrap: "text-safe-ink", dot: "bg-safe-ink" },
  plain: { wrap: "text-caution-ink", dot: "bg-caution-ink" },
} as const

/** Crisp release-gate verdict pill (NOT READY, READY, INCOMPLETE, IN PROGRESS, FIXED). */
export function Stamp({ tone, small = false, children }: { tone: keyof typeof STAMP_INK; small?: boolean; children: ReactNode }) {
  const s = STAMP_INK[tone]
  return (
    <span className={cn("stamp", small && "stamp-sm", s.wrap)}>
      <span className={cn("size-2 shrink-0 rounded-full", s.dot)} aria-hidden="true" />
      {children}
    </span>
  )
}

/** Items joined by a spaced middle dot. */
export function Dotted({ items }: { items: ReactNode[] }) {
  return (
    <>
      {items.filter(Boolean).map((it, i) => (
        <span key={i}>
          {i > 0 && (
            <>
              <wbr />
              <span aria-hidden="true" className="mx-1.5 opacity-60">
                ·
              </span>
            </>
          )}
          {it}
        </span>
      ))}
    </>
  )
}
