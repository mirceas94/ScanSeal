import { Activity, History, Monitor, Moon, PanelLeftClose, PanelLeftOpen, Plus, Settings, ShieldAlert, Sun, Wrench, type LucideIcon } from "lucide-react"
import { useEffect, useState } from "react"
import { NavLink } from "react-router-dom"
import { useConnection, type Link } from "@/lib/connection"
import { applyTheme, getTheme, nextTheme, onTheme, type Theme } from "@/lib/theme"
import { cn } from "@/lib/utils"
import { APP_VERSION } from "@/lib/version"

const NAV: { to: string; label: string; icon: LucideIcon }[] = [
  { to: "/new", label: "New scan", icon: Plus },
  { to: "/scan", label: "Live scan", icon: Activity },
  { to: "/results", label: "Results", icon: ShieldAlert },
  { to: "/history", label: "History", icon: History },
  { to: "/tools", label: "Tools", icon: Wrench },
  { to: "/settings", label: "Settings", icon: Settings },
]

const LINK_TEXT: Record<Link, { text: string; dot: string }> = {
  checking: { text: "Connecting…", dot: "bg-mute animate-pulse" },
  ready: { text: "Local API · 127.0.0.1", dot: "bg-safe-ink" },
  "needs-token": { text: "Token needed", dot: "bg-caution-ink" },
  offline: { text: "API offline", dot: "bg-danger-ink" },
}

const THEME_ICON: Record<Theme, LucideIcon> = { system: Monitor, dark: Moon, light: Sun }

/** The Scope Seal mark inside a crisp blueprint badge tile. */
function Logo() {
  return (
    <span className="grid size-7 shrink-0 place-items-center rounded-md bg-gradient-to-br from-sky-400 to-blue-600 text-white shadow-xs" aria-hidden="true">
      <svg viewBox="0 0 256 256" className="size-[19px]" fill="currentColor">
        <path d="M203.93 87.63A86 86 0 1 1 168.37 52.07" fill="none" stroke="currentColor" strokeWidth="18" />
        <circle cx="188.81" cy="67.19" r="15" />
        <path d="M163.08 75.91A42 42 0 1 0 128 141A19 19 0 1 1 109.69 165.08L90.26 184.51A45 45 0 1 0 128 115A16 16 0 1 1 143.59 95.4Z" />
      </svg>
    </span>
  )
}

export function Rail({ collapsed = false, onToggle }: { collapsed?: boolean; onToggle?: () => void }) {
  const { link, running } = useConnection()
  const [theme, setTheme] = useState<Theme>(getTheme)
  useEffect(() => onTheme(() => setTheme(getTheme())), [])
  const ThemeIcon = THEME_ICON[theme]
  const ToggleIcon = collapsed ? PanelLeftOpen : PanelLeftClose
  const status = LINK_TEXT[link]

  return (
    <nav
      aria-label="Main"
      className={cn(
        "flex h-full flex-col border-r border-line bg-nav px-2 py-4 text-nav-ink",
        !collapsed && "lg:px-3",
      )}
    >
      <div
        className={cn(
          "flex items-center justify-center gap-2.5 px-2 pb-5 pt-0.5 font-bold tracking-[-0.015em] text-nav-ink-active",
          !collapsed && "lg:justify-start",
        )}
        title={`Security Agent v${APP_VERSION}`}
      >
        <Logo />
        {!collapsed && <span className="hidden truncate text-[15px] lg:inline">Security Agent</span>}
      </div>

      <div className="flex flex-col gap-1">
        {NAV.map(({ to, label, icon: Icon }) => (
          <NavLink
            key={to}
            to={to}
            title={to === "/scan" && running ? `${label} (${Math.round(running.overall)}%)` : label}
            aria-label={to === "/scan" && running ? `${label}, running, ${Math.round(running.overall)}%` : label}
            className={({ isActive }) =>
              cn(
                "group relative flex items-center justify-center gap-2.5 rounded-md px-2.5 py-2 font-medium transition-colors duration-150",
                !collapsed && "lg:justify-start",
                isActive
                  ? "bg-nav-active font-semibold text-primary-ink"
                  : "text-nav-ink hover:bg-surface/70 hover:text-nav-ink-active",
              )
            }
          >
            {({ isActive }) => (
              <>
                {isActive && <span className="absolute inset-y-1.5 left-0 w-0.5 rounded-r bg-primary" aria-hidden="true" />}
                <Icon className="size-[17px] shrink-0" aria-hidden="true" />
                {!collapsed && <span className="hidden truncate lg:inline">{label}</span>}
                {to === "/scan" && running && (
                  <>
                    <span
                      className={cn(
                        "absolute right-2 top-2 size-1.5 rounded-full bg-primary animate-pulse",
                        !collapsed && "lg:hidden",
                      )}
                      aria-hidden="true"
                    />
                    {!collapsed && (
                      <span className="ml-auto hidden items-center gap-1.5 rounded-full bg-primary/15 px-2 py-0.5 font-mono text-[11px] font-bold text-primary-ink lg:inline-flex">
                        <span className="size-1.5 rounded-full bg-primary animate-pulse" aria-hidden="true" />
                        {Math.round(running.overall)}%
                      </span>
                    )}
                  </>
                )}
              </>
            )}
          </NavLink>
        ))}
      </div>

      <div
        className={cn(
          "mt-auto flex flex-col gap-2 border-t border-line px-1 pt-3.5 text-label",
          !collapsed && "lg:px-2",
        )}
      >
        <div
          className={cn("flex items-center justify-center gap-2", !collapsed && "lg:justify-start")}
          title={status.text}
        >
          <span className={cn("size-2 shrink-0 rounded-full", status.dot)} aria-hidden="true" />
          {!collapsed && <span className="hidden truncate font-medium text-paper lg:inline">{status.text}</span>}
          <span className={cn("sr-only", !collapsed && "lg:hidden")}>{status.text}</span>
        </div>
        {!collapsed && (
          <div className="hidden text-[11.5px] leading-snug text-mute lg:block">
            <div>Runs on this computer only</div>
            <div className="mt-0.5 font-mono text-[11px] text-mute/80">v{APP_VERSION}</div>
          </div>
        )}
        <button
          type="button"
          onClick={() => {
            const next = nextTheme(theme)
            applyTheme(next)
            setTheme(next)
          }}
          aria-label={`Theme: ${theme}. Switch theme`}
          title={`Theme: ${theme}`}
          className={cn(
            "mt-0.5 flex cursor-pointer items-center justify-center gap-2 rounded-md px-1.5 py-1.5 text-nav-ink transition-colors hover:bg-surface/70 hover:text-nav-ink-active",
            !collapsed && "lg:justify-start",
          )}
        >
          <ThemeIcon className="size-4 shrink-0" aria-hidden="true" />
          {!collapsed && <span className="hidden capitalize lg:inline">{theme} theme</span>}
        </button>
        {onToggle && (
          <button
            type="button"
            onClick={onToggle}
            aria-expanded={!collapsed}
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className={cn(
              "hidden cursor-pointer items-center justify-center gap-2 rounded-md px-1.5 py-1.5 text-nav-ink transition-colors hover:bg-surface/70 hover:text-nav-ink-active lg:flex",
              !collapsed && "lg:justify-start",
            )}
          >
            <ToggleIcon className="size-4 shrink-0" aria-hidden="true" />
            {!collapsed && <span className="truncate">Collapse</span>}
          </button>
        )}
      </div>
    </nav>
  )
}
