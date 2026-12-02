import * as React from "react"
import { cn } from "@/lib/utils"

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      className={cn(
        "h-9 w-full min-w-0 rounded-md border border-line-strong bg-well px-3 text-body text-paper placeholder:text-mute/80 transition-colors hover:border-field focus:border-primary disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-danger-ink",
        className,
      )}
      {...props}
    />
  )
}

export { Input }
