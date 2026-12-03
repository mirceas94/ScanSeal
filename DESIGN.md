# Design: Midnight Blueprint

Source of truth for the ScanSeal UI. Tokens live in `ui/src/index.css`. The **Midnight Blueprint** direction replaced the earlier *Inspection Certificate* theme on 2026-12-02.

## Idea

A dark-first local security engineering workbench that turns multi-scanner output into a clear release gate, live scanner coverage pills, a numbered priority spine, and a docked side-by-side Remediation Workbench — without modal interruptions or category-default neon clutter.

## Colour

- **Dark (default — Midnight Blueprint):** deep indigo-ink ground `#080d17`, rail `#0b1220`, workbench panel `#0f172a`, elevated interactive surface `#152038`, recessed code/log well `#09101d`, rules `#1e2d4a` / `#2c4168`, primary ink `#eef3fc`, muted ink `#92a4c2`, cerulean precision accent `#38bdf8` (`--primary-fg` `#041524`), selected row `#13263f`.
- **Light (Alabaster Blueprint):** drafting-paper ground `#f1f5fa`, clean white surfaces `#ffffff`, rail `#e9eff7`, elevated `#edf2f9`, well `#f7f9fc`, rules `#d4deec`, ink `#0f172a`, muted `#475874`, cobalt-cerulean primary `#0369a1` (`--primary-fg` `#ffffff`), selected row `#e0f2fe`.
- **Semantic severity tokens:** `danger` = Critical, `warn` = High, `caution` = Medium, `notice` = Low, `info` = Info, `safe` = OK / Clean / Fixed. Each provides tinted high-contrast badges (`SEV_SOFT`), proportional bar fills (`SEV_BAR`), and AA-compliant text ink (`SEV_INK`).
- **Accessibility:** All body text, muted ink, tinted badges, and buttons meet WCAG 2.2 AA (>= 4.5:1 text contrast; >= 3:1 UI borders) in both Dark and Light modes. Severity and verdict are always communicated with text and icons, never colour alone.

## Typography

Public Sans Variable for interface copy and JetBrains Mono Variable for paths, code, CWE/CVE IDs, logs, and spine indices — bundled locally via `@fontsource-variable` (no external CDN). Tabular numerals enabled globally.

## Signature workbench patterns

- **Collapsible Navigation Rail:** Five primary destinations (`New scan`, `Live scan`, `Scans`, `Tools`, `Settings`). Smoothly toggles between `220px` (expanded) and `64px` (collapsed) on desktop (`lg+`), persisted in `localStorage` and synced with Settings. Collapsed mode centers icons with tooltips and displays a pulsing indicator dot on Live Scan while a scan is active; expanded mode shows the local API status and stacked app version footer.
- **Release Gate Inspection Seal:** Scalloped 16-lobe rosette medallion (`✓` / `✕` / `!`) overlapping a double-ruled `SCANSEAL` verdict plate (`READY`, `NOT READY`, `INCOMPLETE`, `IN PROGRESS`), paired in the scan header with `← All scans`, a `#id target ▾` Scan Switcher, a segmented `Findings | Compare` mode toggle, metadata strip, and `Export ▾` dropdown.
- **Dual Telemetry Strip:** Interactive severity counters with a proportional horizontal severity bar beside individual scanner coverage pills (`✓ tool` / `! missing`), expandable for per-tool counts and install hints.
- **Unified Scans Workbench (`/scans` & `/scans/:id`):** The archive view offers live filtering, clickable scan rows, inline severity bars, SARIF import, and 1-click Compare. Inside a scan, **Findings** pairs sticky search/filter controls with a numbered priority spine (`01`, `02`…) supporting `↑` / `↓` and `J` / `K` keyboard stepping (`Esc` closes open menus/drawers/dialogs) and a docked right-hand `FindingDetail` inspector (`xl+`; `FindingDrawer` on narrow viewports). Switching to **Compare** reveals an inline Baseline Picker, coverage-loss indicator, interactive 5-tab Delta Filter Strip (`All`, `+ New`, `Changed`, `− Fixed / − Gone`, `Same`), search & severity pills, clickable severity-changed rows, and the same docked inspector topped with a diff-context banner.
- **New Scan, Live Scan & Settings:** New Scan provides per-target-type recent history dropdowns (with live filtering and dismiss) and displays only installed scanners in the toggleable checklist (summarizing uninstalled tools in a compact footer linking to Tools). Live Scan renders a real-time proportional severity strip, phase/tool progress matrix, streaming findings feed, and recessed monospace engine log. Settings pairs Theme, Scan Defaults, Storage & Data (with confirmation-gated scan pruning), and Local API privacy on the left with About & Updates, AI Help, and Keyboard Shortcuts on the right.
