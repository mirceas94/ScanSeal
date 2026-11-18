import type { ReactNode } from "react"
import { cn } from "@/lib/utils"

const TONE = {
  plain: "border border-line text-mute",
  // Grade colours mean grades only (Critical..Info). Status is ink: outlined = note, reversed = needs attention.
  caution: "border border-paper text-paper",
  warn: "bg-paper text-ground",
  safe: "bg-safe text-safe-fg",
} as const

/** Small caps status tag: always a word, never colour alone. */
export function Tag({ tone = "plain", children }: { tone?: keyof typeof TONE; children: ReactNode }) {
  return (
    <span className={cn("inline-block rounded-sm px-1.5 py-0.5 text-label font-black uppercase leading-none tracking-[0.06em]", TONE[tone])}>
      {children}
    </span>
  )
}

const STAMP_INK = { danger: "text-danger-ink", safe: "text-safe-ink", plain: "text-mute" } as const

/** Rubber stamp for the verdict (NOT READY, READY, IN PROGRESS) and for FIXED rows. A word, never colour alone. */
export function Stamp({ tone, small = false, children }: { tone: keyof typeof STAMP_INK; small?: boolean; children: ReactNode }) {
  return <span className={cn("stamp", small ? "stamp-sm" : "text-verdict", STAMP_INK[tone])}>{children}</span>
}

/** Items joined by a spaced middle dot (the font's own dot swallows the space after it). */
export function Dotted({ items }: { items: ReactNode[] }) {
  return (
    <>
      {items.filter(Boolean).map((it, i) => (
        <span key={i}>
          {i > 0 && (
            <>
              <wbr /> {/* a line may break here, so an unbreakable item can wrap whole */}
              <span aria-hidden="true" className="mx-2">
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
