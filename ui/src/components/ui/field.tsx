import type { ReactNode } from "react"

/** Label + control + hint/error. The control must carry the same id as `htmlFor`. */
export function Field({ label, htmlFor, hint, error, children }: { label: string; htmlFor: string; hint?: ReactNode; error?: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={htmlFor} className="text-label font-semibold text-paper">
        {label}
      </label>
      {children}
      {error ? (
        <p id={`${htmlFor}-msg`} role="alert" className="text-label font-medium text-danger-ink">
          {error}
        </p>
      ) : (
        hint && (
          <p id={`${htmlFor}-msg`} className="text-label text-mute">
            {hint}
          </p>
        )
      )}
    </div>
  )
}
