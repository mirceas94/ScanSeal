import { useEffect, useRef, type ReactNode } from "react"

/** Names the window after the screen and moves focus to its heading, so a screen reader hears where it landed. */
export function useScreenHeading(title: string) {
  const ref = useRef<HTMLHeadingElement>(null)
  useEffect(() => {
    document.title = `${title} · Security Agent`
    ref.current?.focus() // also scrolls it into view: <main> keeps its scroll position across screens
  }, [title])
  return ref
}

export function Page({ title, lead, children }: { title: string; lead: string; children?: ReactNode }) {
  const h1 = useScreenHeading(title)
  return (
    <div className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-7 sm:py-7">
      <h1 ref={h1} tabIndex={-1} className="text-verdict font-extrabold focus:outline-none">
        {title}
      </h1>
      <p className="mt-1 max-w-[65ch] text-mute">{lead}</p>
      {children && <div className="mt-8">{children}</div>}
    </div>
  )
}

/** A whole-screen state. `busy` announces a wait, `problem` an error; plain ones say nothing on arrival. */
export function Empty({ title, children, kind }: { title: string; children: ReactNode; kind?: "busy" | "problem" }) {
  return (
    <div
      role={kind === "busy" ? "status" : kind === "problem" ? "alert" : undefined}
      className="rounded-lg border border-line bg-panel px-5 py-6"
    >
      <h2 className="text-title font-bold">{title}</h2>
      <p className="mt-1 max-w-[65ch] text-mute">{children}</p>
    </div>
  )
}
