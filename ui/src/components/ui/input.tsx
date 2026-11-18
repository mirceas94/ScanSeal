import * as React from "react"
import { cn } from "@/lib/utils"

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      className={cn(
        "h-9 w-full min-w-0 rounded-md border border-field bg-well px-3 text-body text-paper placeholder:text-mute hover:border-mute disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-danger-ink",
        className,
      )}
      {...props}
    />
  )
}

export { Input }
