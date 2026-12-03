import { ChevronDown, History, X, type LucideIcon } from "lucide-react"
import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent } from "react"
import { Input } from "@/components/ui/input"
import { filterTargetSuggestions, type TargetKind } from "@/lib/recentTargets"
import { cn } from "@/lib/utils"

interface TargetInputProps {
  id: string
  kind: TargetKind
  value: string
  onChange: (value: string) => void
  suggestions: string[]
  onDismiss?: (value: string) => void
  icon?: LucideIcon
  placeholder?: string
  inputMode?: "url" | "text"
  invalid?: boolean
  describedBy?: string
}

/** Target text input with a live-filtered scan-history dropdown on focus/click/typing and full keyboard navigation. */
export function TargetInput({
  id,
  kind,
  value,
  onChange,
  suggestions,
  onDismiss,
  icon: Icon,
  placeholder,
  inputMode,
  invalid,
  describedBy,
}: TargetInputProps) {
  const listId = useId()
  const wrapRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const [open, setOpen] = useState(false)
  const [active, setActive] = useState(-1)

  const items = useMemo(() => filterTargetSuggestions(suggestions, value, kind), [suggestions, value, kind])
  const showMenu = open && items.length > 0

  useEffect(() => {
    setActive((prev) => (prev >= items.length ? -1 : prev))
  }, [items.length])

  useEffect(() => {
    if (!showMenu || active < 0) return
    document.getElementById(`${listId}-opt-${active}`)?.scrollIntoView({ block: "nearest" })
  }, [showMenu, active, listId])

  useEffect(() => {
    if (!open) return
    const onPointerDown = (e: MouseEvent) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) {
        setOpen(false)
        setActive(-1)
      }
    }
    document.addEventListener("mousedown", onPointerDown)
    return () => document.removeEventListener("mousedown", onPointerDown)
  }, [open])

  function pick(item: string) {
    onChange(item)
    setOpen(false)
    setActive(-1)
  }

  function onKeyDown(e: KeyboardEvent<HTMLInputElement>) {
    if (e.key === "ArrowDown") {
      if (items.length === 0) return
      e.preventDefault()
      if (!open) {
        setOpen(true)
        setActive(0)
      } else {
        setActive((i) => (i + 1) % items.length)
      }
      return
    }
    if (e.key === "ArrowUp") {
      if (!open || items.length === 0) return
      e.preventDefault()
      setActive((i) => (i <= 0 ? items.length - 1 : i - 1))
      return
    }
    if (e.key === "Enter" && showMenu && active >= 0 && active < items.length) {
      e.preventDefault()
      pick(items[active])
      return
    }
    if (e.key === "Escape" && open) {
      e.preventDefault()
      setOpen(false)
      setActive(-1)
    }
  }

  const hasHistory = suggestions.length > 0

  return (
    <div ref={wrapRef} className="relative flex-1 min-w-0">
      {Icon && <Icon className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-mute" aria-hidden="true" />}
      <Input
        ref={inputRef}
        id={id}
        role="combobox"
        aria-expanded={showMenu}
        aria-controls={showMenu ? listId : undefined}
        aria-autocomplete="list"
        aria-activedescendant={showMenu && active >= 0 ? `${listId}-opt-${active}` : undefined}
        aria-invalid={invalid || undefined}
        aria-describedby={describedBy}
        value={value}
        onFocus={() => setOpen(true)}
        onClick={() => setOpen(true)}
        onChange={(e) => {
          onChange(e.target.value)
          setOpen(true)
          setActive(-1)
        }}
        onKeyDown={onKeyDown}
        placeholder={placeholder}
        inputMode={inputMode}
        autoComplete="off"
        spellCheck={false}
        className={cn(Icon && "pl-9", hasHistory && "pr-9")}
      />
      {hasHistory && (
        <button
          type="button"
          tabIndex={-1}
          aria-label={showMenu ? "Hide recent targets" : "Show recent targets"}
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => {
            setOpen((v) => !v)
            inputRef.current?.focus()
          }}
          className="absolute right-1.5 top-1/2 grid size-7 -translate-y-1/2 cursor-pointer place-items-center rounded text-mute transition-colors hover:bg-surface hover:text-paper"
        >
          <ChevronDown className={cn("size-4 transition-transform duration-150", showMenu && "rotate-180")} aria-hidden="true" />
        </button>
      )}

      {showMenu && (
        <div
          id={listId}
          role="listbox"
          aria-label="Recent targets"
          className="absolute left-0 right-0 top-[calc(100%+4px)] z-40 overflow-hidden rounded-lg border border-line-strong bg-panel shadow-[0_14px_34px_rgba(3,7,18,0.55)]"
        >
          <div className="flex items-center justify-between border-b border-line bg-well/80 px-3 py-1.5 text-[11px] font-semibold uppercase tracking-[0.06em] text-mute">
            <span className="inline-flex items-center gap-1.5">
              <History className="size-3" aria-hidden="true" />
              Recent {kind === "web" ? "web targets" : kind === "folder" ? "folders" : "repositories"}
            </span>
            <span className="font-mono tabular-nums">{items.length}</span>
          </div>
          <ul className="max-h-56 overflow-y-auto py-1">
            {items.map((item, idx) => {
              const selected = idx === active
              const exact = item.toLowerCase() === value.trim().toLowerCase()
              return (
                <li
                  key={item}
                  id={`${listId}-opt-${idx}`}
                  role="option"
                  aria-selected={selected}
                  onMouseDown={(e) => e.preventDefault()}
                  onMouseEnter={() => setActive(idx)}
                  onClick={() => pick(item)}
                  className={cn(
                    "group flex cursor-pointer items-center gap-2 px-3 py-2 text-label transition-colors",
                    selected ? "bg-select text-primary-ink" : "text-paper hover:bg-surface/70",
                  )}
                >
                  <span className="min-w-0 flex-1 truncate font-mono text-[12px]" title={item}>
                    {item}
                  </span>
                  {exact && <span className="shrink-0 text-[10.5px] font-semibold text-mute">current</span>}
                  {onDismiss && (
                    <button
                      type="button"
                      tabIndex={-1}
                      aria-label={`Remove ${item} from recent targets`}
                      title="Remove from recent"
                      onMouseDown={(e) => e.preventDefault()}
                      onClick={(e) => {
                        e.stopPropagation()
                        onDismiss(item)
                      }}
                      className="grid size-5 shrink-0 cursor-pointer place-items-center rounded text-mute opacity-60 transition-opacity hover:bg-well hover:text-paper group-hover:opacity-100"
                    >
                      <X className="size-3" aria-hidden="true" />
                    </button>
                  )}
                </li>
              )
            })}
          </ul>
        </div>
      )}
    </div>
  )
}
