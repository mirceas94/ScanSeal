# Changelog

All notable changes to Security Agent are documented in this file.

## [0.3.0] — 2026-12-03

### Added
- **Midnight Blueprint UI & Alabaster Blueprint light mode** — full workbench redesign with a split-pane Results triage view, numbered Priority Spine (`01`, `02`…) with `↑`/`↓` and `J`/`K` keyboard stepping, docked Finding Inspector, Release Gate header, and Dual Telemetry Strip.
- **Collapsible navigation rail** — toggle between expanded (`220px`) and collapsed (`64px`) on desktop (`lg+`), persisted locally and synced with Settings, with a pulsing live-scan indicator dot when collapsed and stacked app version footer.
- **Expanded Settings screen**:
  - **About & Updates** — app version badge (`v0.3.0`), runtime/OS/Python/scanner summary, on-click GitHub Releases update check (`POST /api/app/latest`), and one-click **Copy diagnostics** (zero tokens or scan data).
  - **Scan Defaults** — persisted default scan profile (`Quick` / `Standard` / `Deep`), default sidebar layout, and default Trivy license notes toggle.
  - **Storage & Data** — local data directory path with **Open data folder** (`POST /api/system/open-data-dir`) and **Copy path**, SQLite scan count & size (`GET /api/system`), **Re-run guided setup**, and age-based **Prune old scans** (`POST /api/history/prune`) with dry-run count confirmation.
  - **Keyboard Shortcuts** — built-in triage shortcut reference card.
- **4 new scanners + built-in GraphQL audit** (30 total tools):
  - **WAFW00F** (Web Application Firewall fingerprinting)
  - **checkdmarc** (passive SPF, DMARC, MTA-STS, and DNSSEC audit)
  - **ShellCheck** (static analysis for shell scripts)
  - **Cisco MCP Scanner** (static offline YARA & schema audit for MCP configs)
  - **Built-in GraphQL endpoint audit** (introspection, GraphiQL/Playground exposure, field suggestions, tracing, GET queries, batching, CSRF, alias/directive checks)
- **CI, security & automated release pipelines**:
  - Ruff bug & security lint (`ruff.toml`), Gitleaks secret scanning (`.gitleaks.toml`), `pip-audit`, `npm audit`, `zizmor` workflow auditing, CodeQL (`security-extended`), and automated `v*` tag Windows installer builds (`release.yml` + `packaging/check_version.py`).

### Changed
- Regenerated brand assets, Scope Seal icons, installer wizard bitmaps, README hero poster, and `THIRD_PARTY_NOTICES.md`.
- Updated `README.md`, `DESIGN.md`, and `PRODUCT.md` for `v0.3.0`.

## [0.2.3] — 2026-11-27

- Logged cloned repository cleanup after scans, polished README hero poster and documentation, updated issue templates, and bumped UI/dev dependencies.

## [0.2.2] — 2026-11-19

- Introduced the Scope Seal logo across the app, Windows installer, README poster, and brand kit.
- Tidied the Tools screen layout.

## [0.2.1] — 2026-11-18

- Added wide-screen two-column layout and zoom polish for 1440p/4K displays.

## [0.2.0] — 2026-11-18

- Added optional **AI help** settings (OpenRouter or custom OpenAI-compatible provider, API key stored in Windows Credential Manager and cleaned up on uninstall) and **Explain with AI** in the finding drawer with one-time per-provider preview and no raw evidence sent.
- Single elevated Windows permission prompt and responsive installer/uninstaller window; Tools screen collapses categories and folds completed installs.
- Fixed Nuclei template messaging, `sslyze` unreachable host handling, and EPSS/KEV refresh error reporting.

## [0.1.0] — 2026-11-18

- Initial Windows desktop release of Security Agent: local-only FastAPI backend (`127.0.0.1`) with per-run bearer token, React/Vite UI in `pywebview`, four-phase scan orchestrator, consent gate, SQLite scan history & diff, HTML/PDF/JSON/SARIF/SBOM exports, and Inno Setup 6 Windows installer.
