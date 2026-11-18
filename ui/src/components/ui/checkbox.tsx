import * as React from "react"
import { cn } from "@/lib/utils"

/** Native checkbox (keyboard and screen readers for free), tinted from the palette. */
function Checkbox({ className, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  return (
    <input
      type="checkbox"
      className={cn("size-4 shrink-0 cursor-pointer accent-[var(--primary)] disabled:cursor-not-allowed disabled:opacity-50", className)}
      {...props}
    />
  )
}

export { Checkbox }
