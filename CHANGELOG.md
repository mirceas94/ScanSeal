# Changelog

All notable changes to **ScanSeal** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- **Contributing guide** - `.github/CONTRIBUTING.md` explains setup, checks, pull request rules and where to report what.
- **GitHub issue forms** - nine forms covering bugs, install and startup, scanner failures, wrong or missed results, command line and CI, features, new scanners, accessibility and documentation, each with a privacy check.

## [0.5.0] - 2026-12-25

### Added
- **Saved Projects (scan presets)** — save target, profile, scope, API/GraphQL URLs, license notes, and tool overrides as named presets on **New scan**, reload or update them in one click, and filter **Scans** by project. When a scan belongs to a Saved Project, **Compare** and **Trends** follow the project across target port or URL changes. Presets never store login headers, passwords, or authorization flags.
- **Bulk suppress & Suppression Manager** — select multiple findings on a scan's results (including `Shift+Click` range selection and **Select all visible**) and suppress them in one step. A new **Suppressions** tab on **Scans** (`/scans?tab=suppressions`) lists every active, expiring (`<14 days`), and expired suppression with search, filters, and single or bulk **Revoke**.
- **Line-drift resilient suppressions** — code and secret findings now carry a location-independent fingerprint (excluding line numbers), so inserting lines earlier in a file no longer resurrects a suppressed false positive. Duplicate identical lines in the same file stay protected from ambiguous matches, and clicking **Undo** revokes fingerprint-matched suppressions cleanly.
- **Suppression-aware Trends view** — switch between **Findings**, **Compare**, and **Trends** on any scan. An inline SVG chart (with an accessible data table toggle) plots open findings by severity and suppressed counts across up to 30 complete runs alongside clickable release-gate verdict markers (`READY`, `NOT READY`, `INCOMPLETE`) that reflect active suppressions and broken tools.
- **Custom timeouts & universal path exclusions** — a new **Scan timeouts & exclusions** section in **Settings** (saved to `%USERPROFILE%\.scanseal\settings.json`) lets you scale all scanner timeouts (`0.5×`–`4.0×`), set per-tool timeout overrides (`90`–`7200` s, keeping internal crawler/fuzzer budgets valid), and configure repo-relative `exclude_paths` globs (merged with repo-local `.scanseal.toml`). Path exclusions apply uniformly across all source and dependency scanners (pre-scan where supported plus universal post-filtering) and are disclosed in the Results header and HTML, PDF, and JSON reports.
- **Dead-token auth preflight warning** — when header auth is configured, ScanSeal probes the target URL once before DAST starts and surfaces an actionable warning (and blocks a false `READY` verdict) if the server responds with `401`/`403` or redirects to a login page.
- **CI ergonomics on New scan & Results** — **Copy CLI command** copies the exact PowerShell-safe `scanseal-cli.exe scan ...` invocation (never copying raw secrets; emits `--auth-header-env SCANSEAL_AUTH_HEADER` for header auth), and **Save as `.scanseal.toml`** exports your current desktop form settings straight into a valid repository config file.

### Changed
- **Longer time limits in Standard scans** — ZAP and Nuclei now get up to 30 minutes each instead of 15, so fewer Standard scans stop before all checks have run. A Standard scan can now take up to about an hour.
- **Expanded technology detection for Nuclei** — `httpx` → Nuclei tag mapping in Standard now recognizes dozens more web frameworks, gateways, and infrastructure platforms (including Astro, SvelteKit, Remix, Phoenix, Hasura, Kong, MinIO, Prometheus, Harbor, Argo CD, Vault, Directus, PocketBase, Auth0, Okta, Varnish, and more).
- **Updated pinned scanner versions & built-in Semgrep rules** — refreshed verified SHA-256 pins for TruffleHog (`3.101.0`), OSV-Scanner (`2.8.1`), and SkillSpector (`2.14.0`); expanded built-in offline `configs/semgrep.yml` from 6 to 11 rules (adding unsafe `yaml.load`, `verify=False`, React `dangerouslySetInnerHTML`, `child_process.exec`, and `tempfile.mktemp`).
- **Hardened multi-cookie auth headers & `build.bat` Python lookup** — ensured multi-cookie and non-ASCII `Cookie:` headers serialize safely across TOML/YAML/INI tool config files, and made `packaging/build.bat` fall back to `py -3.13` when `python` is not on `PATH`.
- **`.scanseal.toml` `exclude_paths` is now active** — removed the v0.4.0 "reserved for v0.5.0" notice; both the desktop app and `scanseal-cli.exe` now enforce `exclude_paths` and honor line-drift fingerprints on suppressions.

## [0.4.1] - 2026-12-16

### Changed
- **Update button for more tools** — if you installed a Python tool such as SQLMap or sslyze yourself, **Update** on the **Tools** screen now installs ScanSeal's own up-to-date copy and uses that one. Your copy stays as it is.
- **Newer scanner versions** — ScanSeal now installs httpx 1.13.1, Katana 1.9.0 and TruffleHog 3.100.1. When a tool has an even newer release that ScanSeal has no checksum for yet, the **Tools** screen says so.

### Fixed
- **GuardDog showed as missing right after it was installed** — GuardDog's version command crashes on many Windows PCs, and ScanSeal took that for a broken install. ScanSeal now reads the version without running GuardDog, which also stops the tool check from going online.
- **No update status for Checkov** — **Check for updates** now shows whether Checkov is current.

## [0.4.0] - 2026-12-14

### Added
- **Scan sites that need a login** — the authentication header you enter (for example `Authorization: Bearer …`) is now sent by every web and API scanner: httpx, Katana, Nuclei, feroxbuster, ffuf, Dalfox, Schemathesis, SQLMap, and the built-in header, sensitive-data and GraphQL checks. The header is only ever sent to the target's own address. Where a tool supports it (Nuclei, Katana, feroxbuster, ffuf, SQLMap, httpx), the header is passed in a temporary file that is deleted after the scan, so it never appears in the Windows process list. Crawlers and fuzzers stay away from the logout address you set, so they don't end your session mid-scan.
- **Command-line app: `scanseal-cli.exe`** — the installer now puts a console version next to `ScanSeal.exe` (in `%LOCALAPPDATA%\Programs\ScanSeal` by default; it is not added to `PATH`). It can do what the desktop app does, so you can use it in scripts and CI:
  - What to scan: `--repo` (with `--shallow`), `--api-spec`, `--graphql-url`
  - Which scanners: `--enable`, `--disable`, `--licenses`
  - Logging in: `--auth-header-env` (reads the header from an environment variable, so it stays out of your shell history)
  - Reports: `--json`, `--html`, `--pdf`, `--sbom` (also works for `--repo` scans)
  - Other: `--version`, `--no-history`, `--ignore-suppressions`, `--refresh-enrichment`

  CLI reports now include EPSS and CISA KEV risk data too, and still work offline.
- **Per-project settings with `.scanseal.toml`** — save a project's scan settings in a `.scanseal.toml` file in its folder. The CLI loads it automatically, including from repositories cloned with `--repo`. On **New scan**, ScanSeal shows what the file contains and only uses it after you click **Apply repo settings**; the applied scope appears as chips you can clear. For safety, the file cannot mark a target as authorized or hold credentials, is limited to 64 KB, and only accepts known settings. `exclude_paths` is already accepted but will take effect in v0.5.0.
- **Smarter Nuclei scans in the Standard profile** — Standard now adds Nuclei templates that match the technologies httpx detected on the site (for example a web server or CMS). Deep still runs all non-intrusive templates.
- **One scan at a time** — the desktop app, the CLI and database updates can no longer run on top of each other. If one is already running, the other stops with a "busy" message instead of clashing over ZAP, the tool databases or your scan history.

### Changed
- **Engine log shows what the scan is doing** — the **Engine log** tab on **Live scan** now shows the whole run: the target, profile and login mode; the stages and scanners that will run; each tool's command (with credentials and temporary folders hidden); what one tool hands to the next (httpx → Nuclei, Katana → the web scanners); ZAP's stages; how long each tool took and how it exited; how many duplicates were merged; and a summary at the end. You can search the log, show only problems (**All / Issues**), **Copy** it, and jump to the **Latest** line.
- **Tidier New scan layout on wide screens** — the **Scanners** panel is now exactly as tall as the left column (**Target**, **Scan profile**, **API & authentication**) and adjusts when an "out-of-date databases" notice appears or the left column changes size.
- `scanseal-cli.exe` is smaller (desktop-only components are left out), and every release build now checks that it starts.
- **Documentation** — the README, `SECURITY.md`, issue templates and release notes now cover `scanseal-cli.exe` (how to run it from PowerShell and Command Prompt, and where it is installed), `.scanseal.toml`, scanning with a login header, Nuclei's technology matching, the new Engine log, the grey "skipped" scanner pills, fixing broken tool installs, and the exact names of Settings options. TruffleHog's description is corrected: it always runs offline and never tests found secrets against live services.

### Fixed
- **Clicking a notification resized the window** — clicking a scan-finished notification while ScanSeal was open un-maximized it or reset it to its default size. Now the window is only restored when it was minimized.
- **Wrong versions and missed updates for OWASP ZAP, sslyze and MCP Scanner** — their installed versions are now detected correctly (for ZAP, without starting Java), and **Tools → Check for updates** now finds new versions of all three.
- **Checkov crashed with `ModuleNotFoundError`** when a different Python version came first on `PATH`; it now always runs with the Python it was installed with. When Checkov or Bandit fail or print nothing, you now see the real error instead of `Expecting value: line 1 column 1 (char 0)`.
- **Broken tool installs showed as installed** — a leftover or broken launcher (from `uv` or `pip`) no longer counts as an installed tool. ScanSeal uses another working copy, or shows the tool as *Missing* so you can reinstall it from **Tools**. When a SkillSpector job fails, its real error message is now kept.
- **Skipped scanners looked like warnings** — scanners that don't apply to the target now appear in neutral grey instead of with an amber warning triangle, and are counted separately from the scanners that ran.
- **Tool notes were missing on Live scan** — notes on finished tools (for example, that a tool could not use your login settings) now appear on **Live scan** as well as in the Results coverage dialog. Skipped scanners no longer print warnings in CLI output.
- A scan of a cloned repository whose `.scanseal.toml` was rejected stayed *running* in the scan history forever. It is now marked *failed*, and the temporary clone is still deleted.
- `.scanseal.toml` no longer accepts `syft` under `[tools]`: Syft creates SBOMs and is not a scanner you can switch on or off.

### Security
- **Secrets are kept out of results and logs** — login headers, tokens and passwords in addresses (`https://user:password@host`) are removed from findings, live scan events, tool status messages and error messages before they reach the scan history, exports or the screen.
- **Login headers stay on the target site** — ScanSeal's built-in checks drop the login header if a redirect leads to a different site, refuse redirects to anything other than `http`/`https`, and limit how many redirects they follow.

## [0.3.9] - 2026-12-04

### Added
- **ScanSeal remembers its window** — size, position and maximized state are restored on the next start. If the saved position is off every screen (for example, a monitor was unplugged), Windows places the window instead.

### Changed
- **AI help connection errors say what went wrong** — **Test connection** and **Explain with AI** now tell apart a timeout (the provider did not answer within 30 seconds), a failed secure connection (a proxy or antivirus may be intercepting HTTPS), and a provider that cannot be reached at all. Before, all three showed "Could not reach …".

## [0.3.8] - 2026-12-04

### Fixed
- **Clicking the scan-finished notification did nothing** — it now opens that scan's results. An open ScanSeal window comes to the front and shows the scan; if ScanSeal is closed, it starts on that scan. For this, the installer registers a `scanseal:` link, which accepts nothing but a scan number.

## [0.3.7] - 2026-12-04

### Added
- **Scan-finished notification** — when a scan ends while ScanSeal is in the background, Windows shows a notification ("Scan complete: 12 findings", "Scan failed" or "Scan stopped"), the taskbar button flashes and the system sound plays. This works from every screen. Notifications need the installed app; when run from source, the taskbar button only flashes. Turn it off in **Settings → Scan defaults → Notify me when a scan finishes**.

### Changed
- The window, the Start menu shortcut and the desktop shortcut now share one Windows app ID (`ScanSeal.App`), so a pinned ScanSeal and the open window use one taskbar button, and notifications are labelled ScanSeal.
- **README rewritten for first-time users** — grouped contents, a 5-minute start, how to read the verdict and the fix list, a comparison of the scan profiles, troubleshooting, how to update and uninstall, where your data is stored, and a glossary.
- The command-line scan for scripts and CI (`python -m backend scan`, with `--fail-on`, `--sarif` and exit codes) is now documented.
- Documentation corrected: Semgrep uses ScanSeal's built-in rules by default, not the Semgrep registry (`--config auto`). To add registry rules, set the `SEMGREP_RULES` environment variable.
- `SECURITY.md` now lists the supported versions and what happens after you report a problem. Release notes link to the getting-started guide and say that updating keeps your scans.

### Removed
- `DESIGN.md` and `PRODUCT.md` (internal design notes) are no longer published.

### Fixed
- **Tools sat at 0% until they finished** — every scanner now shows a rising progress estimate while it runs, including the built-in Nmap, Semgrep, Gitleaks, Trivy, npm audit and pip-audit runs. The estimate is based on time and stops at 90%; a finished tool shows 100%.
- On the scan results screen, the severity and scanner coverage cards are now the same width, and the findings list and finding details below them split the screen at the same point.
- **The installer could not install zizmor, WAFW00F and checkdmarc** ("code 1") when a folder on your `PATH` was a junction or symlink that Windows does not trust during Setup. pip now runs with only Windows' own folders on `PATH`, and the setup log keeps pip's error text when an install fails.
- The "these tools could not be installed" message no longer interrupts a silent install (`/SUPPRESSMSGBOXES`).

## [0.3.6] - 2026-12-03

### Fixed
- **Theme, default scan profile and recent targets were forgotten on every start** — the window used a new local port each time, and saved preferences belong to the port. ScanSeal now reuses the last port when it is free.
- `packaging/build.bat` no longer deletes the tools installed into `dist\ScanSeal` (`bin`, `pytools`, `installed-tools.txt`): it sets them aside while PyInstaller rebuilds the folder and puts them back afterwards. The installer still ships without them.
- **AI explanations showed raw Markdown** (`**bold**`, backticks, `1.` lists). Bold text, inline code and lists are now formatted; anything else, including HTML, stays plain text.

## [0.3.5] - 2026-12-03

### Changed
- The UI build no longer warns about the 548 kB bundle: the desktop app loads it from disk, so the warning limit is now 700 kB.
- Tests use `httpx2` (2.16.2) for Starlette's `TestClient`, because `httpx` support is deprecated there.
- `THIRD_PARTY_NOTICES.md` is regenerated from a fresh build environment. The previous list came from an outdated one (setuptools 65.5.0, now 84.2.1), and several bundled packages moved up a patch version.

### Fixed
- **`packaging/build.bat` failed on Python 3.12+ when `.venv-build` already existed** — an old build environment kept setuptools 65.5.0, which crashes PyInstaller. The build environment is now recreated on every run (`python -m venv --clear`). A failed step now prints *BUILD FAILED* and, if the script was double-clicked, keeps the window open.
- **A freshly installed tool could keep showing *Missing* until ScanSeal was restarted** — a tool check still running when the install finished could save its old answer. Such a check no longer saves its answer.
- **Small leftovers after uninstalling** — the uninstaller now also removes Nuclei's `nuclei<digits>` and Semgrep's `semgrep-mcp` scratch folders in `%TEMP%`, Bandit's cache files in `%LOCALAPPDATA%\Python Entry Points` (only the ones created by ScanSeal's own tools; the folder is removed if nothing else is in it), and the `%LOCALAPPDATA%\Programs` folder if it is empty.
- **The built-in secret check reported names as secrets** — every `password =` or `api_key:` line was a High finding, so a scan of ScanSeal's own source code reported 38 false findings (field names, types, `api_key = api_key.strip()`, empty defaults). In code, a value now only counts if it is a quoted text of 6 or more characters; `.env`, YAML, INI and similar files still match unquoted values.
- Bandit no longer reports finding IDs as weak cryptography (B324): they are identifiers, now hashed with `sha1(..., usedforsecurity=False)`.
- **The SBOM export disappeared from the Export menu** for scans of a GitHub address, with no hint why (ScanSeal deletes the cloned repository when the scan ends, and Syft needs the source folder). The *CycloneDX SBOM* option now always shows and, for such a scan, is greyed out with "Needs a scan of a local folder, not a GitHub address".
- **OSV-Scanner reported made-up Critical findings** — for a `requirements.txt`, it worked out the dependencies itself and guessed old versions (`bottle 0.9.8`, `h11 0.9.0`, `anyio 4.9.0`, `certifi 2026.7.22`) that the project does not use. It now only checks the versions the file actually lists (`--no-resolve`).
- The Settings screen no longer stops at about 1000 px wide when the window is maximized: it fills the width like the other screens.
- The live scan's findings list shows the newest 200 findings; it now says so when a scan has more, instead of looking complete.

## [0.3.4] - 2026-12-03

### Fixed
- **SkillSpector install blocked by Windows Defender** — Defender wrongly flags the GitHub source download (`Trojan:MacOS/Multiverze!rfn`, a false alarm caused by sample files inside it) and deletes it during the install, which showed up as `Errno 22 ... pip-unpack`. SkillSpector now installs from PyPI instead (version 2.13.8, checksum-pinned).
- If a pip install fails because of that antivirus alert, ScanSeal now explains that Windows Security probably removed the download and how to allow it, instead of showing a bare `Errno 22`.
- **Leftovers after removing a tool or uninstalling ScanSeal** — SQLMap's history (`%LOCALAPPDATA%\sqlmap`), Syft's cache (`%LOCALAPPDATA%\cache\syft`) and ZAP's home folder (`~\.scanseal\zap`) stayed behind. Removing the tool on the **Tools** screen (with *Also delete this tool's data*) and the uninstaller now delete them. The Tools screen also offers to delete ZAP's GraalVM and Selenium caches, which before only the uninstaller removed.
- **A scan could start while a tool was being installed, removed or updated**, and then fail in confusing ways. It now waits and shows *ScanSeal is busy*.
- When a tool's data folder cannot be deleted (for example, a file is in use), the Tools screen names the folder instead of showing a server error, and the tool shows as removed.
- **Deleted scans left their findings on disk** — the scan history database kept deleted data (including secret evidence) until it was overwritten; it is now wiped immediately (`secure_delete`). Each scan also left an unused JSON copy of its findings in `~\.scanseal\output\scan_results.json`, which stayed even after the scan was deleted from history; it is now removed when the scan ends.
- Scans list: double-clicking **Delete** no longer shows a false *Not deleted* error, and the count says *of the newest 200* when the list is capped.
- Finding details: the suppress form now starts from its defaults for each finding, instead of keeping the previous finding's status and number of days.

## [0.3.3] - 2026-12-03

### Changed
- **Clearer scan profiles** — **Quick** runs 13 fast, passive scanners. **Standard** (21 scanners, the recommended check before a release) adds Nmap, WAFW00F, Checkov, TruffleHog, Grype, ZAP active scanning, Katana, Nuclei and ffuf. **Deep** (23 scanners, the most thorough) adds recursive directory discovery with feroxbuster and in-depth XSS testing with Dalfox. Quick stays fast, and Standard no longer runs feroxbuster and ffuf together, which did the same work twice.
- The **Scanners & tools** tab on the Tools screen now counts all 30 tools, including the SBOM exporter Syft (`30/30`).
- Release notes on GitHub now include a **Good to know** section: the Windows SmartScreen notice, that scanners are downloaded separately, the authorized-targets warning, and links to the licenses and README.

### Security
- Fixed all 21 issues reported by GitHub CodeQL code scanning (none open), including safer HTML parsing in `backend/ui_files.py`, stricter checks on the file paths the app serves, and only accepting known tool names in the installer and uninstaller.

## [0.3.2] - 2026-12-03

### Added
- **Python is installed for you when needed** — clicking **Install** on a Python-based scanner now installs Python 3.13 for your user account first if Python is missing or too old (MCP Scanner and SkillSpector need 3.12 or newer). No admin rights or terminal commands needed.
- **Clean uninstall** — a Python installed this way is removed when you uninstall ScanSeal, together with the tools ScanSeal downloaded (`{app}\pytools` and `{app}\bin`).

### Changed
- Python 3.13 is now installed for the current user only, both by the app and by `ScanSeal-Setup.exe`: no Windows admin (UAC) prompt, and no change to the system `PATH`.

### Fixed
- **The Tools screen updates live** — during a batch install, each scanner switches from *Missing* to *Installed* as soon as it is done, and the list refreshes at the end even if one of the installs fails.

## [0.3.1] - 2026-12-03

### Added
- **One Scans screen** — the Results and History screens are merged into a single **Scans** screen. Search your past scans, click one to open it, switch to another scan from the header (`#id target ▾`), and flip between **Findings** and **Compare**. Old `/results` and `/history` links still work.
- **New Compare view** — pick a scan to compare against (with a warning if it covered fewer scanners), filter by **All**, **New**, **Changed**, **Fixed / Gone** or **Same**, search and filter by severity, and step through findings with `↑`/`↓` or `J`/`K`. Any finding, including one whose severity changed, opens in the Finding Inspector with a note explaining what changed.
- **Recent targets on New scan** — the web address, local folder and GitHub repository fields each remember recent entries, which you can filter by typing, pick with the keyboard, or remove one by one.

### Changed
- **New verdict seal** — the Release Gate verdict is now a stamped rosette seal (`✓` / `✕` / `!`) over a `SCANSEAL` plate.
- **New scan only lists installed scanners** — scanners that are not installed are no longer shown as checkboxes. A short note at the bottom links to **Tools** (and mentions it if your profile is missing some). They are not counted as active and don't trigger the consent check.

### Removed
- Unused internal code: old placeholder scanners and helper modules that nothing called anymore.

### Fixed
- **OWASP ZAP failed on first run with `RemoteDisconnected`** — the ZAP that ScanSeal manages no longer downloads updates or add-ons while it starts, no longer contacts ZAP's servers, and retries if it is not ready yet.
- Fixed a stray backspace character in the pattern that checks inline scripts against the app's Content Security Policy (`backend/ui_files.py`).
- **New scan could not be submitted** when both an old saved folder and an old GitHub repository loaded at the same time, leaving a hidden tab blocking the form.
- Cleaned up code-quality (Ruff) warnings in the tests and end-to-end scripts.

## [0.3.0] - 2026-12-03

### Added
- **Collapsible sidebar** — switch between a full (`220px`) and an icon-only (`64px`) sidebar on desktop-sized windows. Your choice is remembered and also available in Settings. When collapsed, a pulsing dot shows that a scan is running, and the app version is shown at the bottom.
- **More in Settings**:
  - **About & updates** — app version, how ScanSeal is running, a summary of your system and scanners, a **Check for app updates** button (only checks when you click it), and **Copy diagnostics** (never includes tokens or scan data).
  - **Scan defaults** — default scan profile (**Quick** / **Standard** / **Deep**), default sidebar layout, and whether Trivy reports license notes by default.
  - **Storage & data** — where your data is stored, with **Open data folder** and **Copy path**; how many scans are stored and how much space they use; **Re-run guided setup**; and **Prune old scans** by age, which tells you how many scans will be deleted before it deletes them.
  - **Keyboard shortcuts** — a list of the shortcuts for working through findings (`↓`/`J`, `↑`/`K`, `Esc`).
- **4 new scanners and a built-in GraphQL check** (30 tools in total):
  - **WAFW00F** — detects a Web Application Firewall, and warns when one may block active web scans.
  - **checkdmarc** — checks a domain's email security DNS records (SPF, DMARC, MTA-STS) and DNSSEC, without touching the server.
  - **ShellCheck** — finds bugs in shell scripts (`.sh`, `.bash`, `.ksh`, `.dash`).
  - **Cisco MCP Scanner** — checks MCP tool, prompt, resource and config JSON files offline.
  - **Built-in GraphQL check** — no install needed. Looks for exposed introspection, GraphiQL/Playground, field suggestions, tracing or verbose errors, queries over GET, batching, form-based CSRF, and missing alias/directive limits.
- **Automated checks and releases** — every change is checked for bugs, leaked secrets, vulnerable dependencies and unsafe GitHub workflows (Ruff, Gitleaks, pip-audit, npm audit, zizmor, CodeQL), issue reports use forms, and pushing a version tag builds the Windows installer with a `SHA256SUMS.txt` checksum file.

### Changed
- **Renamed to ScanSeal**, with a new Scope Seal logo and an **Inspection Seal** stamp on Results that shows the Release Gate verdict: `READY`, `NOT READY` or `INCOMPLETE`.
- **New look** — a dark indigo theme ("Midnight Blueprint") with a matching light theme ("Alabaster Blueprint"). Results are now split into two panes: a list of numbered findings in priority order (`01`, `02`…, step through with `↑`/`↓` or `J`/`K`) and a docked Finding Inspector. Severity counts and scanner coverage are shown in a clickable bar at the top, with the verdict seal pinned beside them.
- New brand artwork for the app icons, installer and README, and a regenerated `THIRD_PARTY_NOTICES.md`.
- Updated `README.md`, `DESIGN.md` and `PRODUCT.md` for v0.3.0.
- Updated bundled dependencies (`uvicorn` 0.55.0, `lucide-react` 1.83.0, `react-router-dom` 7.18.7, `vite` 8.4.0).

### Security
- GitHub workflows now pin every action to an exact commit and run with read-only permissions by default; Ruff's Bandit security rules are enforced; and the diagnostics export never contains secrets.

## [0.2.3] - 2026-11-27

### Changed
- The log now records when the temporary copy of a GitHub repository is deleted after a scan.
- Polished the README poster, documentation and issue templates.
- Updated UI and Python development dependencies (`lucide-react`, `tailwind-merge`, `react-router-dom`, `ruff`).

## [0.2.2] - 2026-11-19

### Added
- New Scope Seal logo in the desktop app, the Windows installer and the README.

### Changed
- Tidied the layout and grouping of the Tools screen.

## [0.2.1] - 2026-11-18

### Added
- Two-column layout and better scaling on wide 1440p and 4K screens.

## [0.2.0] - 2026-11-18

### Added
- **AI help (optional)** — connect OpenRouter or any OpenAI-compatible provider in Settings. API keys are stored in Windows Credential Manager and removed when you uninstall.
- **Explain with AI** in the finding details. The first time you use a provider, ScanSeal shows exactly what will be sent and asks for your consent; raw evidence is never sent.
- The installer and uninstaller ask for Windows admin permission only once, and their window stays responsive.
- Tool categories on the Tools screen can be collapsed, and finished installs fold away.

### Fixed
- Clearer error messages when Nuclei templates are missing, an `sslyze` host cannot be reached, or the EPSS / CISA KEV data cannot be refreshed.
- **Include opt-in tools** now always selects every opt-in tool.
- Downloads now trust the `certifi` certificate list, and `pip-audit` keeps its cache inside the app folder.

## [0.1.0] - 2026-11-18

### Added
- First Windows desktop release (then called Security Agent, now ScanSeal):
  - Runs entirely on your computer: the backend only listens on `127.0.0.1` and uses a new access token every run.
  - Desktop window built with React + Vite inside `pywebview`.
  - Scans run in four phases, and active scans need your explicit consent first.
  - Scan history with comparison between scans, stored in SQLite.
  - Export to HTML, PDF, JSON, SARIF and CycloneDX SBOM.
  - Windows installer built with Inno Setup 6.

[Unreleased]: https://github.com/mirceas94/ScanSeal/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/mirceas94/ScanSeal/compare/v0.4.1...v0.5.0
[0.4.1]: https://github.com/mirceas94/ScanSeal/compare/v0.4.0...v0.4.1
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
