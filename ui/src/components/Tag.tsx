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

const STAMP_TONE = {
  danger: "text-danger-ink",
  safe: "text-safe-ink",
  plain: "text-caution-ink",
} as const

/** 16-lobe scalloped inspection rosette medallion centered at (20, 20) in a 40x40 viewBox. */
const ROSETTE_PATH =
  "M20.0,4.2 Q23.9,0.2 26.0,5.4 Q31.2,3.2 31.2,8.8 Q36.8,8.8 34.6,14.0 Q39.8,16.1 35.8,20.0 " +
  "Q39.8,23.9 34.6,26.0 Q36.8,31.2 31.2,31.2 Q31.2,36.8 26.0,34.6 Q23.9,39.8 20.0,35.8 " +
  "Q16.1,39.8 14.0,34.6 Q8.8,36.8 8.8,31.2 Q3.2,31.2 5.4,26.0 Q0.2,23.9 4.2,20.0 " +
  "Q0.2,16.1 5.4,14.0 Q3.2,8.8 8.8,8.8 Q8.8,3.2 14.0,5.4 Q16.1,0.2 20.0,4.2 Z"

function SealMedallion({ tone, small }: { tone: keyof typeof STAMP_TONE; small: boolean }) {
  return (
    <svg
      viewBox="0 0 40 40"
      className={cn("stamp-medallion shrink-0", small ? "size-7" : "size-10")}
      aria-hidden="true"
    >
      <path d={ROSETTE_PATH} className="stamp-rosette" />
      <circle cx="20" cy="20" r="12.4" fill="none" stroke="currentColor" strokeOpacity="0.58" strokeWidth="1.2" />
      <circle cx="20" cy="20" r="9.8" fill="none" stroke="currentColor" strokeOpacity="0.42" strokeWidth="0.95" strokeDasharray="1.8 2.1" />
      {tone === "safe" && (
        <path
          d="M15 20.4 L18.5 23.9 L25.4 16.5"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      )}
      {tone === "danger" && (
        <path
          d="M16 16 L24 24 M24 16 L16 24"
          fill="none"
          stroke="currentColor"
          strokeWidth="2.5"
          strokeLinecap="round"
        />
      )}
      {tone === "plain" && (
        <>
          <path d="M20 14.4 V21.2" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" />
          <circle cx="20" cy="25.2" r="1.45" fill="currentColor" />
        </>
      )}
    </svg>
  )
}

/** Authentic ScanSeal Inspection Seal: scalloped rosette medallion + double-ruled stamped verdict plate. */
export function Stamp({ tone, small = false, children }: { tone: keyof typeof STAMP_TONE; small?: boolean; children: ReactNode }) {
  return (
    <span className={cn("stamp", small && "stamp-sm", STAMP_TONE[tone])}>
      <SealMedallion tone={tone} small={small} />
      <span className="stamp-plate">
        {!small && <span className="stamp-kicker" aria-hidden="true">SCANSEAL</span>}
        <span className="stamp-word">{children}</span>
      </span>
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
