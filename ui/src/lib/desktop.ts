import { useEffect, useState } from "react"

/** The desktop window's native bridge (folder picker), or undefined in a browser tab. pywebview adds it after the
 *  page loads and then fires `pywebviewready`, so a render-time check alone would miss it. */
export function useDesktopBridge() {
  // pywebview creates `api` empty and fills it in just before `pywebviewready`: an empty one is not a bridge yet
  const now = () => (window.pywebview?.api?.pick_folder ? window.pywebview.api : undefined)
  const [bridge, setBridge] = useState(now)
  useEffect(() => {
    if (bridge) return
    const ready = () => setBridge(now())
    window.addEventListener("pywebviewready", ready)
    return () => window.removeEventListener("pywebviewready", ready)
  }, [bridge])
  return bridge
}
