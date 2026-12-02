import { AlertTriangle, Inbox, LoaderCircle } from "lucide-react"
import { useEffect, useRef, type ReactNode } from "react"
import { cn } from "@/lib/utils"

/** Names the window after the screen and moves focus to its heading, so a screen reader hears where it landed. */
export function useScreenHeading(title: string) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} · Security Agent`
    ref.current?.focus()
  }, [title])
  return ref
}

export function Page({
  title,
  lead,
  actions,
  children,
  className,
}: {
  title: string
  lead: string
  actions?: ReactNode
  children?: ReactNode
  className?: string
}) {
  const h1 = useScreenHeading(title)
  return (
    <div className={cn("mx-auto w-full max-w-[1440px] px-4 py-6 sm:px-7 sm:py-6", className)}>
      <header className="flex flex-wrap items-end justify-between gap-4 border-b border-line pb-5">
        <div className="min-w-0">
          <h1 ref={h1} tabIndex={-1} className="text-verdict font-bold tracking-[-0.025em] text-paper focus:outline-none">
            {title}
          </h1>
          <p className="mt-1 max-w-[68ch] text-body text-mute">{lead}</p>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </header>
      {children && <div className="mt-6">{children}</div>}
    </div>
  )
}

/** A whole-screen state. `busy` announces a wait, `problem` an error; plain ones say nothing on arrival. */
export function Empty({ title, children, kind }: { title: string; children: ReactNode; kind?: "busy" | "problem" }) {
  return (
    <div
      role={kind === "busy" ? "status" : kind === "problem" ? "alert" : undefined}
      className="sheet flex items-start gap-4 px-5 py-6"
    >
      <span
        className={cn(
          "grid size-10 shrink-0 place-items-center rounded-lg border",
          kind === "problem"
            ? "border-danger/35 bg-danger/15 text-danger-ink"
            : kind === "busy"
              ? "border-primary/35 bg-primary/15 text-primary-ink"
              : "border-line-strong bg-surface text-mute",
        )}
        aria-hidden="true"
      >
        {kind === "problem" ? (
          <AlertTriangle className="size-5" />
        ) : kind === "busy" ? (
          <LoaderCircle className="size-5 animate-spin motion-reduce:animate-none" />
        ) : (
          <Inbox className="size-5" />
        )}
      </span>
      <div className="min-w-0">
        <h2 className="text-title font-bold text-paper">{title}</h2>
        <p className="mt-1 max-w-[65ch] text-mute">{children}</p>
      </div>
    </div>
  )
}
