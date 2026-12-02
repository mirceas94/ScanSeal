export type Theme = "dark" | "light" | "system"

export function getTheme(): Theme {
  try {
    const t = localStorage.getItem("sa-theme")
    if (t === "light" || t === "dark" || t === "system") return t
    return "dark"
  } catch {
    return "dark"
  }
}

export function applyTheme(theme: Theme): void {
  if (theme === "system") delete document.documentElement.dataset.theme
  else document.documentElement.dataset.theme = theme
  try {
    localStorage.setItem("sa-theme", theme)
  } catch {
    /* not persisted */
  }
  window.dispatchEvent(new Event("sa-theme")) // the rail and Settings both show the theme
}

/** Calls back when another control changes the theme; returns the unsubscribe. */
export function onTheme(cb: () => void): () => void {
  window.addEventListener("sa-theme", cb)
  return () => window.removeEventListener("sa-theme", cb)
}

export const nextTheme = (t: Theme): Theme => (t === "dark" ? "light" : t === "light" ? "system" : "dark")
