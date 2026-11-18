import { Activity, History, Monitor, Moon, Plus, Settings, ShieldAlert, Sun, Wrench, type LucideIcon } from "lucide-react"
import { useEffect, useState } from "react"
import { NavLink } from "react-router-dom"
import { useConnection, type Link } from "@/lib/connection"
import { applyTheme, getTheme, nextTheme, onTheme, type Theme } from "@/lib/theme"
import { cn } from "@/lib/utils"

const NAV: { to: string; label: string; icon: LucideIcon }[] = [
  { to: "/new", label: "New scan", icon: Plus },
  { to: "/scan", label: "Scan", icon: Activity },
  { to: "/results", label: "Results", icon: ShieldAlert },
  { to: "/history", label: "History", icon: History },
  { to: "/tools", label: "Tools", icon: Wrench },
  { to: "/settings", label: "Settings", icon: Settings },
]

const LINK_TEXT: Record<Link, { text: string; dot: string }> = {
  checking: { text: "Connecting", dot: "bg-nav-ink" },
  ready: { text: "API connected", dot: "bg-safe" },
  "needs-token": { text: "Token needed", dot: "bg-nav-ink-active" },
  offline: { text: "API not reachable", dot: "bg-danger" },
}

const THEME_ICON: Record<Theme, LucideIcon> = { system: Monitor, dark: Moon, light: Sun }

/** A small inspection stamp: a tilted ruled box with a tick. */
function Logo() {
  return (
    <svg viewBox="0 0 256 256" className="size-[26px] shrink-0" aria-hidden="true" fill="none" stroke="currentColor" strokeLinecap="round" strokeLinejoin="round" strokeWidth="14">
      <circle cx="128" cy="128" r="88" />
      <path d="M128 18V48M128 208V238M18 128H48M208 128H238" />
      <path d="M128 68 L174 85 V131 C174 158 152 177 128 188 C104 177 82 158 82 131 V85 Z" />
      <path d="M106 128 L123 146 L152 108" strokeWidth="16" />
    </svg>
  )
}

export function Rail() {
  const { link, running } = useConnection()
  const [theme, setTheme] = useState<Theme>(getTheme)
  useEffect(() => onTheme(() => setTheme(getTheme())), [])
  const ThemeIcon = THEME_ICON[theme]
  const status = LINK_TEXT[link]

  return (
    <nav aria-label="Main" className="flex h-full flex-col gap-0.5 bg-nav px-2 py-5 text-nav-ink lg:px-3.5">
      <div className="flex items-center gap-2.5 px-2 pb-5 font-extrabold tracking-[0.01em] text-nav-ink-active">
        <Logo />
        <span className="hidden lg:inline">Security Agent</span>
      </div>

      {NAV.map(({ to, label, icon: Icon }) => (
        <NavLink
          key={to}
          to={to}
          title={label}
          aria-label={to === "/scan" && running ? `${label}, running, ${Math.round(running.overall)}%` : label}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-md px-2.5 py-2 font-semibold transition-colors",
              isActive ? "bg-nav-active text-nav-ink-active" : "text-nav-ink hover:bg-nav-active/60 hover:text-nav-ink-active",
            )
          }
        >
          <Icon className="size-[18px] shrink-0" aria-hidden="true" />
          <span className="hidden lg:inline">{label}</span>
          {to === "/scan" && running && (
            <span className="ml-auto hidden items-center gap-1.5 text-label text-nav-ink-active lg:flex">
              <span className="size-2 bg-nav-ink-active" aria-hidden="true" />
              {Math.round(running.overall)}%
            </span>
          )}
        </NavLink>
      ))}

      <div className="mt-auto flex flex-col gap-2 px-1 pt-4 text-label lg:px-2.5">
        <div className="flex items-center gap-2" title={status.text}>
          <span className={cn("size-2 shrink-0", status.dot)} aria-hidden="true" />
          <span className="hidden lg:inline">{status.text}</span>
          <span className="sr-only lg:hidden">{status.text}</span>
        </div>
        <div className="hidden lg:block">Runs on this computer only</div>
        <button
          type="button"
          onClick={() => {
            const next = nextTheme(theme)
            applyTheme(next)
            setTheme(next)
          }}
          aria-label={`Theme: ${theme}. Switch theme`}
          title={`Theme: ${theme}`}
          className="flex items-center gap-2 rounded-md py-1.5 hover:text-nav-ink-active"
        >
          <ThemeIcon className="size-4" aria-hidden="true" />
          <span className="hidden capitalize lg:inline">{theme}</span>
        </button>
      </div>
    </nav>
  )
}
