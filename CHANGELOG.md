# Changelog

All notable changes to **ScanSeal** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.0] - 2026-12-14

### Added
- **Authenticated scanning across all web & API tools** — header authentication (`Name: value`) now propagates origin-scoped to `httpx`, `katana`, `nuclei`, `feroxbuster`, `ffuf`, `dalfox`, `schemathesis`, `sqlmap`, and built-in HTTP header, sensitive-data, and GraphQL checks. Tools that support config/header files (`nuclei`, `katana`, `feroxbuster`, `ffuf`, `sqlmap`, `httpx`) load headers from auto-deleted temp files inside the scan workdir so secrets stay off process `argv`, and crawlers/fuzzers exclude `logout_regex` endpoints so stateful sessions stay alive.
- **Centralized secret scrubbing** — every `Finding`, `ScanEvent`, tool status detail, and subprocess error/timeout message is scrubbed of auth credentials and URL userinfo before reaching history, exports, or UI streams.
- **Tech-aware Nuclei scanning in Standard profile** — technologies fingerprinted by `httpx` in the network phase are normalized and appended to Nuclei's `-tags` list in `Standard` mode, while `Deep` mode keeps running all non-intrusive templates without `-tags`.
- **Standalone `scanseal-cli.exe` & full CLI/CI parity** — the Windows installer now ships a console binary (`scanseal-cli.exe`) alongside `ScanSeal.exe` in the app folder (`%LOCALAPPDATA%\Programs\ScanSeal` by default; `PATH` is not modified). Added `--version`, `--repo`, `--shallow`, `--api-spec`, `--graphql-url`, `--licenses`, `--enable`/`--disable`, `--auth-header-env`, `--json`, `--html`, `--pdf`, `--sbom` (exported before cloned repos are deleted), `--no-history`, `--ignore-suppressions`, `--refresh-enrichment`, and offline-safe EPSS/KEV enrichment on CLI reports.
- **Cross-process scan lock** — a Windows named mutex (`Local\ScanSeal.ScanLock`, with `flock` fallback off Windows) prevents desktop scans, CLI scans, and database refreshes from colliding on ZAP, tool databases, or `history.db`.
- **Repo-local `.scanseal.toml` configuration** — zero-dependency TOML (`tomllib`) configuration auto-loaded by the CLI (including inside cloned `--repo` targets, with authorization re-gating) and previewed on **New scan** with an explicit **Apply repo settings** banner and visible, clearable scope chips. Enforces a 64 KB limit, symlink containment, and a strict key allowlist (never allows `authorized` or credentials; `exclude_paths` is validated and reserved for `v0.5.0`).

### Changed
- **Transparent live Engine log** — the **Engine log** tab on **Live scan** now streams full execution details: target/profile/auth-mode summary, scheduled stages & scanners, sanitized tool commands (binary basename only, temp workdirs masked, all credentials scrubbed), technology & crawl handoffs (`httpx` → `nuclei`, `katana` → web scanners), ZAP stage transitions, per-tool timings & exit codes, phase dedup counts, and a final severity/coverage summary — plus live text search, **All / Issues** filtering, **Copy**, and **Latest** jump controls.
- **Balanced New scan layout** — on wide desktop screens (`xl+`), the right-hand **Scanners** panel now matches the exact height of the left column (**Target**, **Scan profile**, and **API & authentication**) and automatically shrinks its scroll area whenever a stale-database notification appears above it or the left column resizes.
- **Lean `scanseal-cli.exe` packaging & release verification** — excluded desktop-only packages (`webview`, `fastapi`, `uvicorn`, `starlette`, `pydantic`) from the CLI PyInstaller build and added `--version` / `--help` smoke checks for `scanseal-cli.exe` to the automated Windows release workflow.

### Security
- **Origin-scoped redirect hardening** — built-in authenticated HTTP requests (`scanners/http_auth.py`) resolve relative redirects safely, cap redirect hops, reject non-`http(s)` redirect schemes, and strip auth headers on any cross-origin redirect.

### Fixed
- **Notification click preserves window size and maximized state** — clicking a scan-finished Windows notification while ScanSeal is open now only calls `SW_RESTORE` when the window is actually minimized (`IsIconic`), instead of un-maximizing or resetting an open window to its default size.
- **Version detection & update checks for OWASP ZAP, sslyze, and MCP Scanner** — ZAP now reads its installed version from `zap-<ver>.jar` (zero JVM startup), `sslyze` and `mcp-scanner` read their installed package metadata (`sslyze` / `cisco-ai-mcp-scanner`), and **Tools → Check for updates** now checks `cisco-ai-mcp-scanner` on PyPI and compares ZAP & `sslyze` versions properly.
- **Checkov `.cmd` launcher & JSON output handling** — `tools/binpath.py` now resolves `..\python.exe` for standard Python `Scripts\checkov.cmd` installs (not only venv `Scripts\python.exe`), fixing `ModuleNotFoundError` crashes when a different Python version is first on `PATH`. Checkov and Bandit adapters also handle empty stdout cleanly on exit `0` and surface real `stderr` errors on exit `1` instead of `Expecting value: line 1 column 1 (char 0)`.
- **Broken external tool shims detected cleanly** — `tools/registry.py` now rejects orphaned/broken `uv` or `pip` launchers (such as `uv trampoline` errors or Python import tracebacks during version probes) and falls through to working copies or marks the tool Missing so **Tools** can install a working copy. `MultiJobAdapter` / SkillSpector also preserve real `stderr` error details when a job fails.
- **Scanner coverage pills for skipped tools** — tools that were cleanly skipped (not applicable to the target) now show in neutral styling instead of an amber warning triangle and are counted separately from tools that actually ran.
- **Live scan tool notes** — non-empty status notes on completed tools (such as form-login-only or non-applicable auth reminders) now appear on **Live scan** as well as the Results coverage dialog, and skipped adapters no longer emit warning logs in CLI output.
- **Cloned-repo config failure cleanup** — if a cloned repository's `.scanseal.toml` fails validation or authorization re-gating, its scan history row is cleanly marked `failed` instead of staying `running`, while the temporary clone is still removed.
- **`.scanseal.toml` tool allowlist** — rejected non-scanner utility `syft` in `[tools]` toggles so `.scanseal.toml` validates cleanly against actual runnable scanners.

### Documentation
- Updated `README.md`, `SECURITY.md`, issue templates, and the release-notes template for `scanseal-cli.exe` (Windows PowerShell and Command Prompt invocation and non-`PATH` install location), `.scanseal.toml`, origin-scoped header auth, `httpx` → Nuclei tech tags, the upgraded **Live scan → Engine log**, skipped-tool coverage pills, broken-shim troubleshooting, exact Settings labels, and corrected TruffleHog's description to reflect that it always runs offline (`--no-verification`).

## [0.3.9] - 2026-12-04

### Added
- **ScanSeal remembers its window** — size, position and maximized state are restored on the next start. If the saved position is off every screen (a monitor was unplugged), Windows places the window instead.

### Changed
- **AI help connection errors say what went wrong** — "Test connection" and "Explain with AI" now tell a timeout (the provider did not answer within 30 seconds) and a failed secure connection (a proxy or antivirus may be intercepting HTTPS) apart from a provider that cannot be reached at all. Before, all three showed "Could not reach …".

## [0.3.8] - 2026-12-04

### Fixed
- **Clicking the scan-finished notification did nothing** — it now opens that scan's results. An open ScanSeal window comes to the front and shows the scan; when ScanSeal is closed, it starts on that scan. The installer registers a `scanseal:` link for this, which accepts nothing but a scan number.

## [0.3.7] - 2026-12-03

### Added
- **Scan-finished notification** — when a scan ends while the ScanSeal window is in the background, Windows shows a notification ("Scan complete: 12 findings", or "Scan failed" / "Scan stopped"), the taskbar button flashes and the system sound plays. It works from every screen. The notification needs the installed app; a run from source only flashes. Turn it off in **Settings → Scan defaults → Notify me when a scan finishes**.

### Changed
- The window, the Start menu shortcut and the desktop shortcut now share one Windows app id (`ScanSeal.App`), so a pinned ScanSeal and the open window are one taskbar button and notifications are labelled ScanSeal.

### Fixed
- **Tools sat at 0% until they finished** — every scanner now shows a rising progress estimate while it runs, including the built-in Nmap, Semgrep, Gitleaks, Trivy, npm audit and pip-audit runs. The estimate is time-based and stops at 90%; a finished tool shows 100%.
- The severity and scanner coverage cards on the scan results screen are now the same width, and the findings list and finding details below them split the screen at the same point.
- **The installer could not install zizmor, WAFW00F and checkdmarc** ("code 1") when a folder on the user's PATH was a junction or symlink Windows does not trust inside Setup. pip now runs with only Windows' own folders on PATH, and the setup log keeps pip's error text when an install fails.
- The "these tools could not be installed" message no longer interrupts a silent install (`/SUPPRESSMSGBOXES`).

### Documentation
- **README rewritten for first-time users** — grouped contents, a 5-minute start, how to read the verdict and the fix list, a profile comparison, troubleshooting, update and uninstall steps, where data is stored, and a glossary.
- The command-line scan for scripts and CI (`python -m backend scan`, with `--fail-on`, `--sarif` and exit codes) is now documented.
- Corrected: Semgrep uses ScanSeal's built-in rules by default, not the Semgrep registry (`--config auto`). Registry rules are added with the `SEMGREP_RULES` environment variable.
- `SECURITY.md` now lists supported versions and what happens after a report. Release notes link to the getting-started guide and say that updating keeps your scans.
- `DESIGN.md` and `PRODUCT.md` (internal design notes) are no longer published.

## [0.3.6] - 2026-12-03

### Fixed
- The window forgot its theme, default scan profile and recent targets on every launch: it used a new local port each time and the browser storage belongs to the port. It now reuses the last port when it is free.
- `packaging/build.bat` no longer deletes the tools installed into `dist\ScanSeal` (`bin`, `pytools`, `installed-tools.txt`): it sets them aside while PyInstaller rebuilds the folder and puts them back at the end. The installer still ships without them.
- The AI explanation in the finding details showed raw Markdown (`**bold**`, backticks, `1.` lists). Bold, inline code and lists are now rendered; anything else, including HTML, stays plain text.

## [0.3.5] - 2026-12-03

### Fixed
- **`packaging/build.bat` failed on Python 3.12+ when `.venv-build` already existed** — an old venv kept setuptools 65.5.0, whose `pkgutil.ImpImporter` call crashes PyInstaller's setuptools hook. The build venv is now recreated on every run (`python -m venv --clear`). A failed step now prints *BUILD FAILED* and, when the script was double-clicked, keeps the window open.
- A tool check that was still running when an install finished could store its old "missing" answer after the install cleared the tool cache, so a freshly installed tool kept showing *Missing* until ScanSeal was restarted. Such a check no longer caches its answer.
- **Small leftovers after uninstalling** — the uninstaller now also removes Nuclei's `nuclei<digits>` and Semgrep's `semgrep-mcp` scratch folders in `%TEMP%`, Bandit's entry-point cache files in `%LOCALAPPDATA%\Python Entry Points` (only those written by ScanSeal's own tool environments; the folder goes when nothing else is in it), and the empty `%LOCALAPPDATA%\Programs` folder (only when nothing else is in it).
- **Built-in secret check reported names as secrets** — any `password =` / `api_key:` line was a High finding, so a scan of ScanSeal's own source reported 38, all false (field names, types, `api_key = api_key.strip()`, empty defaults). In code a value now counts only as a quoted literal of 6+ characters; `.env`, YAML, INI and similar files still match unquoted values.
- Finding IDs are hashed with `sha1(..., usedforsecurity=False)`: they are identifiers, and Bandit no longer reports them as weak crypto (B324).
- **The SBOM export disappeared from the Export menu** for scans of a GitHub address, with no hint why (ScanSeal deletes the clone when the scan ends, and Syft needs the source folder). The *CycloneDX SBOM* item now always shows and, for such a scan, is greyed out with "Needs a scan of a local folder, not a GitHub address".
- **OSV-Scanner reported invented Critical findings** — for a `requirements.txt` it resolved the dependencies itself and guessed old versions (`bottle 0.9.8`, `h11 0.9.0`, `anyio 4.9.0`, `certifi 2026.7.22`) that the app does not use. It now checks only the versions the manifest states (`--no-resolve`).
- The Settings screen no longer stops at about 1000 px when the window is maximized: it fills the width like the other screens.
- The live scan's findings list shows the newest 200; it now says so when a scan has more, instead of looking complete.

### Changed
- The UI build no longer warns about the 548 kB bundle: the desktop app loads it from disk, so the warning limit is 700 kB.
- Tests use `httpx2` (2.16.2) for Starlette's `TestClient`, which deprecated `httpx`.
- `THIRD_PARTY_NOTICES.md` regenerated from a fresh build venv: the previous list came from a stale one (setuptools 65.5.0, now 84.2.1) and several bundled packages moved up a patch version.

## [0.3.4] - 2026-12-03

### Fixed
- **SkillSpector install blocked by Windows Defender** — the pinned GitHub source archive is flagged (`Trojan:MacOS/Multiverze!rfn`, a false positive on bundled sample payloads) and removed while pip unpacks it, which surfaced as `Errno 22 ... pip-unpack`. SkillSpector now installs from its PyPI wheel (2.13.8, SHA-256 pinned) instead.
- A pip install that fails with that antivirus signature now says Windows Security probably removed the download and how to allow it, instead of a bare `Errno 22`.
- **Leftovers after removing a tool or uninstalling ScanSeal** — SQLMap's history (`%LOCALAPPDATA%\sqlmap`), Syft's cache (`%LOCALAPPDATA%\cache\syft`) and ZAP's home (`~\.scanseal\zap`) stayed behind. Removing the tool from the Tools screen (with *Also delete this tool's data*) and the uninstaller now delete them, and the Tools screen also offers ZAP's GraalVM and Selenium caches, which only the uninstaller removed before.
- A scan could start while a tool was still being installed, removed, or its database updated, and then fail in confusing ways. It now waits with a clear message (*ScanSeal is busy*).
- When a tool's data folder cannot be deleted (a file in use), the Tools screen names the folder instead of showing a server error, and the tool shows as removed.
- **Deleted scans left their findings on disk** — SQLite kept deleted rows (secret evidence included) in free pages of `history.db`; they are now overwritten (`secure_delete`). Each scan also left a full JSON copy of its findings in `~\.scanseal\output\scan_results.json`, which nothing reads and which outlived the scan in history; it is now deleted when the scan ends.
- Scans list: a double-clicked **Delete** no longer shows a false *Not deleted* error, and the count says *of the newest 200* when the list is capped.
- Finding details: the suppress form now starts from its defaults for each finding instead of keeping the previous finding's status and days.

## [0.3.3] - 2026-12-03

### Changed
- **Smarter tiered scan profile defaults** — separated **Quick** (13 fast passive scanners), **Standard** (21 balanced release-gate scanners: adds Nmap, WAFW00F, Checkov, TruffleHog, Grype, ZAP active, Katana, Nuclei & flat `ffuf`), and **Deep** (23 exhaustive scanners: adds recursive `feroxbuster` & deep `Dalfox` XSS fuzzing) so Quick stays fast and Standard no longer duplicates recursive brute-forcing (`feroxbuster` on top of `ffuf`).
- Counted all 30 tools (including SBOM exporter Syft) in the Tools screen **Scanners & tools** tab badge (`30/30`).
- Automated release notes (`packaging/extract_release_notes.py`) now include the **Good to know** section (SmartScreen notice, unbundled scanners, authorized-targets warning, and license/README links).

### Security
- Resolved all 21 GitHub CodeQL code scanning alerts (0 open): replaced `<script>` regex with stdlib `HTMLParser` in `backend/ui_files.py`, hardened static file path checks with `os.path.realpath` prefix validation, enforced canonical registry names at installer/uninstaller allowlist boundaries, and scoped CodeQL via `.github/codeql/codeql-config.yml`.

## [0.3.2] - 2026-12-03

### Added
- **One-click automatic Python 3.13 prerequisite install** — clicking **Install** on any Python-based scanner (including Python 3.12+ tools like **MCP Scanner** and **SkillSpector**) now automatically installs Python 3.13 per-user when missing or older than required, without asking for admin rights or manual terminal commands.
- **Clean uninstall tracking** — any Python 3.13 prerequisite auto-installed by ScanSeal is recorded in `installed-tools.txt` so uninstalling removes it along with `{app}\pytools` and `{app}\bin`, leaving nothing behind.

### Changed
- Python 3.13 installs (both in-app and in `ScanSeal-Setup.exe`) now run strictly per-user (`--scope user --override "/quiet InstallAllUsers=0 InstallLauncherAllUsers=0 Include_launcher=0 Include_test=0 PrependPath=0"`), eliminating Windows UAC prompts and avoiding global `PATH` changes.

### Fixed
- **Tools screen live & partial-batch refresh** — scanners now flip from `Missing` to `Installed` live as each item in a batch completes, and partial batches (where some tools succeed and one fails) always refresh the inventory on completion.

## [0.3.1] - 2026-12-03

### Added
- **Unified Scans workbench (`/scans` & `/scans/:id`)** — consolidated the separate Results and History sidebar screens into one **Scans** archive with live search, clickable scan rows, a header **Scan Switcher** (`#id target ▾`), and a segmented **`Findings | Compare`** mode toggle (with automatic redirects from legacy `/results` and `/history` URLs).
- **Rebuilt inline Compare workbench** — Baseline Picker with coverage-loss alerts, interactive 5-tab Delta Filter Strip (`All`, `+ New`, `Changed`, `− Fixed / − Gone`, `Same`), search and severity filter pills, `↑`/`↓` and `J`/`K` keyboard stepping, and clickable severity-changed findings paired with full details and a diff-context banner inside the docked Finding Inspector.
- **Per-target-type recent history dropdowns** on **New scan** (Web app address, Local folder, GitHub repository) with live substring filtering, keyboard navigation, and individual dismiss controls.

### Changed
- **Scalloped 16-lobe Inspection Seal** — redesigned the Release Gate verdict badge into a stamped rosette medallion (`✓` / `✕` / `!`) overlapping a double-ruled `SCANSEAL` plate.
- **Installed-only scanner checklist on New scan** — uninstalled scanners are no longer shown as toggleable checkboxes; they are summarized in a compact footer linking to **Tools** (with a brief profile-coverage notice if needed) and excluded from active-tool counts and consent checks.

### Fixed
- **OWASP ZAP first-run `RemoteDisconnected` failures** — disabled automatic add-on/update hot-reloads in the managed ZAP daemon (`checkForUpdates=false`, `checkAddonUpdates=false`, `installAddonUpdates=false`, `installScannerRules=false`, `callhome.enabled=false`) and added transient startup `ConnectionError` retries.
- Fixed a literal backspace character in `backend/ui_files.py`'s CSP inline-script regex (`\bsrc=`).
- Fixed a stale `localStorage` edge case on **New scan** where both folder and GitHub repository values could load together and block submission behind an inactive tab.
- Removed dead Python modules/helpers (`scanners/clear_cache.py`, `tools/semgrep_tool.py`, `ZAPMockScanner`, `TrivyContainerScanner`, `ScanResult`, `check_hardcoded_secrets`, and unused DAST/dependency/network placeholders), removed unused UI exports (`SEV_FILL`), and cleaned up Ruff/escape warnings across tests and E2E scripts.

## [0.3.0] - 2026-12-03

### Added
- **Rebranded to ScanSeal** with the Scope Seal mark and a double-ruled **Inspection Seal** Release Gate verdict stamp (`READY` / `NOT READY` / `INCOMPLETE`) on Results.
- **Midnight Blueprint UI & Alabaster Blueprint light mode** — dark-first indigo-slate workbench with a split-pane Results triage view, pinned Release Gate Inspection Seal, clickable Dual Telemetry Strip (severity counters + scanner coverage pills), numbered Priority Spine (`01`, `02`…) with `↑`/`↓` and `J`/`K` keyboard stepping, and a docked Finding Inspector.
- **Collapsible navigation rail** — smoothly switches between expanded (`220px`) and collapsed (`64px`) on desktop (`lg+`), persisted locally and synced with Settings, with a pulsing live-scan indicator dot when collapsed and a stacked app version footer.
- **Expanded Settings screen**:
  - **About & Updates** — displays app version (`v0.3.0`), runtime mode, OS/Python/scanner summary, an on-click **Check for app updates** button (`POST /api/app/latest`), and **Copy diagnostics** (zero tokens or scan data).
  - **Scan Defaults** — persisted default scan profile (`Quick` / `Standard` / `Deep`), default sidebar layout, and default Trivy license notes toggle.
  - **Storage & Data** — local data directory path with **Open data folder** (`POST /api/system/open-data-dir`) and **Copy path**, SQLite scan count & size (`GET /api/system`), **Re-run guided setup**, and age-based **Prune old scans** (`POST /api/history/prune`) with dry-run count confirmation.
  - **Keyboard Shortcuts** — reference card for built-in triage shortcuts (`↓`/`J`, `↑`/`K`, `Esc`).
- **4 new scanners + built-in GraphQL audit** (30 total tools):
  - **WAFW00F** — Web Application Firewall fingerprinting (warns when a WAF may suppress active DAST probes).
  - **checkdmarc** — passive DNS audit of SPF, DMARC, MTA-STS, and DNSSEC records.
  - **ShellCheck** — static analysis for `.sh`, `.bash`, `.ksh`, and `.dash` shell scripts.
  - **Cisco MCP Scanner** — static offline YARA & schema audit for MCP tool/prompt/resource/config JSON files.
  - **Built-in GraphQL Endpoint Audit** — zero-install checks for introspection, GraphiQL/Playground exposure, field suggestions, tracing/verbose errors, GET queries, batching, form-encoded CSRF, and alias/directive limits.
- **CI, security & automated release pipelines** — Ruff bug/security linting (`ruff.toml`), Gitleaks secret scanning (`.gitleaks.toml`), `pip-audit`, `npm audit`, `zizmor` workflow auditing (SHA-pinned actions), CodeQL (`security-extended`), YAML GitHub Issue Forms, and tag-driven Windows installer releases (`release.yml` + `SHA256SUMS.txt` + `packaging/check_version.py`).

### Changed
- Regenerated Scope Seal brand assets, app icons, installer wizard bitmaps, README hero poster, and `THIRD_PARTY_NOTICES.md`.
- Updated `README.md`, `DESIGN.md`, and `PRODUCT.md` for `v0.3.0`.
- Bumped bundled dependencies (`uvicorn` 0.55.0, `lucide-react` 1.83.0, `react-router-dom` 7.18.7, `vite` 8.4.0).

### Security
- Enforced strict SHA-pinned GitHub Actions, read-only default workflow permissions, Ruff Bandit security rules, and zero-secret diagnostics export.

## [0.2.3] - 2026-11-27

### Changed
- Logged cleanup of temporary cloned repositories after GitHub repo scans.
- Polished the README hero poster, documentation, and issue templates.
- Updated UI and Python development dependencies (`lucide-react`, `tailwind-merge`, `react-router-dom`, `ruff`).

## [0.2.2] - 2026-11-19

### Added
- Introduced the Scope Seal logo across the desktop app, Windows installer, README poster, and brand kit.

### Changed
- Tidied the Tools screen layout and visual grouping.

## [0.2.1] - 2026-11-18

### Added
- Wide-screen two-column layout and scaling polish for 1440p and 4K displays.

## [0.2.0] - 2026-11-18

### Added
- Optional **AI help** settings (OpenRouter or custom OpenAI-compatible provider) storing API keys in Windows Credential Manager and clearing them on uninstall.
- **Explain with AI** in the finding drawer with one-time per-provider consent preview and zero raw evidence transmission.
- Single elevated Windows permission prompt and responsive installer/uninstaller window; collapsible categories and folded finished installs on Tools.

### Fixed
- Clearer error messages for missing Nuclei templates, unreachable `sslyze` hosts, and EPSS/CISA KEV refresh failures.
- **Include opt-in tools** now selects every opt-in tool consistently; downloads trust `certifi` roots and `pip-audit` keeps its cache inside the app folder.

## [0.1.0] - 2026-11-18

### Added
- Initial Windows desktop release (originally named Security Agent, now ScanSeal): local-only FastAPI backend (`127.0.0.1`) with per-run bearer token, React + Vite UI inside `pywebview`, four-phase scan orchestrator, explicit active-scan consent gate, SQLite scan history & diff, HTML/PDF/JSON/SARIF/CycloneDX SBOM exports, and Inno Setup 6 Windows installer.

[Unreleased]: https://github.com/mirceas94/ScanSeal/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/mirceas94/ScanSeal/compare/v0.3.9...v0.4.0
[0.3.9]: https://github.com/mirceas94/ScanSeal/compare/v0.3.8...v0.3.9
[0.3.8]: https://github.com/mirceas94/ScanSeal/compare/v0.3.7...v0.3.8
[0.3.7]: https://github.com/mirceas94/ScanSeal/compare/v0.3.6...v0.3.7
[0.3.6]: https://github.com/mirceas94/ScanSeal/compare/v0.3.5...v0.3.6
[0.3.5]: https://github.com/mirceas94/ScanSeal/compare/v0.3.4...v0.3.5
[0.3.4]: https://github.com/mirceas94/ScanSeal/compare/v0.3.3...v0.3.4
[0.3.3]: https://github.com/mirceas94/ScanSeal/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/mirceas94/ScanSeal/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/mirceas94/ScanSeal/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/mirceas94/ScanSeal/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/mirceas94/ScanSeal/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/mirceas94/ScanSeal/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/mirceas94/ScanSeal/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/mirceas94/ScanSeal/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mirceas94/ScanSeal/releases/tag/v0.1.0
