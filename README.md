<p align="center">
  <img src="docs/assets/poster.svg" alt="ScanSeal — Midnight Blueprint local Windows security workbench. 30 open-source scanners, one prioritized fix list, nothing leaves your machine." width="100%">
</p>

<p align="center">
  <a href="https://github.com/mirceas94/ScanSeal/releases/latest">
    <img src="https://img.shields.io/badge/Version-v0.3.5-0f172a?style=flat-square&color=38bdf8&labelColor=0b1220" alt="Version v0.3.5">
  </a>
  <a href="https://github.com/mirceas94/ScanSeal/releases/latest">
    <img src="https://img.shields.io/badge/Windows-10%20%2F%2011-0f172a?style=flat-square&logo=windows&logoColor=38bdf8&labelColor=0b1220" alt="Windows 10 / 11">
  </a>
  <img src="https://img.shields.io/badge/Scanners-30%20Open--Source-0f172a?style=flat-square&color=38bdf8&labelColor=0b1220" alt="30 Open-Source Scanners">
  <img src="https://img.shields.io/badge/Runtime-100%25%20Local%20(127.0.0.1)-0f172a?style=flat-square&color=34d399&labelColor=0b1220" alt="100% Local">
  <a href="https://github.com/mirceas94/ScanSeal/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/mirceas94/ScanSeal/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0b1220" alt="CI Status">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-0f172a?style=flat-square&color=60a5fa&labelColor=0b1220" alt="MIT License">
  </a>
</p>

<h3 align="center">
  Run 30 real open-source security scanners from one local Windows desktop workbench.<br>
  Deduplicated findings, honest coverage, and a prioritized fix list — with zero cloud, zero accounts, and zero telemetry.
</h3>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#workbench-screens">Screens</a> ·
  <a href="#scan-engine--phases">4-Phase Engine</a> ·
  <a href="#scanner-inventory-30-tools">30 Tools</a> ·
  <a href="#safety-consent--privacy">Safety &amp; Privacy</a> ·
  <a href="#architecture--development">Development</a>
</p>

---

> [!CAUTION]
> **Authorized targets only.** Use ScanSeal strictly on applications, repositories, and networks you own or have written permission to test. Port scans and active web scans send attack traffic and can be illegal against systems you do not control. See [Safety, Consent & Privacy](#safety-consent--privacy).

---

## Why ScanSeal

Developers and small teams shouldn't need to stitch together 30 CLI flags, JSON schemas, and SARIF parsers just to answer **"is this release safe to ship, and what do I fix first?"**

| Capability | How ScanSeal handles it |
|---|---|
| **One deduplicated fix queue** | Overlapping alerts from ZAP, Semgrep, Trivy, Grype, Nuclei, Gitleaks, and more collapse into a single finding showing every agreeing scanner. |
| **Release-gate verdict** | Every scan resolves to **`READY`**, **`NOT READY`**, or **`INCOMPLETE`** — a missing, failed, or timed-out scanner never masquerades as "0 findings". |
| **Exploit-aware triage** | Maps findings to **CWE**, **CVE**, **OWASP Top 10 2021**, and **CVSS**, enriched with **CISA KEV** (known exploited) and **EPSS** 30-day exploitation probability. |
| **AI-ready fix workflow** | One-click **Copy AI fix prompt** builds a local prompt for your coding assistant (evidence excluded unless you opt in), plus optional plain-language **Explain with AI**. |
| **Regression diffs & exports** | Compare any two scans of the same target (**New**, **Fixed / Gone**, **Severity Changed**, **Unchanged**) and export **HTML**, **PDF**, **JSON**, **SARIF**, or **CycloneDX SBOM**. |
| **Strict local boundary** | FastAPI backend binds exclusively to `127.0.0.1` with a per-run bearer token. No account, no SaaS sync, no telemetry. |

---

## Scan Engine & Phases

Every scan orchestrates up to **four phases**, running only the scanners that are installed and enabled for your profile:

```mermaid
flowchart LR
  T["Target<br/>Web URL · Local Folder · GitHub Repo"] --> P1["1. Network<br/>Nmap · sslyze · httpx · WAFW00F · checkdmarc · Headers"]
  P1 --> P2["2. Source Code (SAST)<br/>Semgrep · Gitleaks · TruffleHog · Bandit · Checkov · Hadolint · ShellCheck · zizmor · MCP/Skills"]
  P2 --> P3["3. Dependencies<br/>Trivy · Grype · pip-audit · npm audit · OSV-Scanner · GuardDog"]
  P3 --> P4["4. Web App (DAST)<br/>OWASP ZAP · GraphQL Audit · Nuclei · Katana · Dalfox · ffuf · feroxbuster · SQLMap"]
  P4 --> R["Deduplicated Fix Queue<br/>Verdict · Coverage Pills · Exports · Diff"]
```

| Phase | Target | What it detects |
|---|---|---|
| **Network** | Web URL | Missing security headers, open ports & services, weak TLS/certificates, WAF fingerprinting, SPF/DMARC/MTA-STS/DNSSEC posture, technology stack fingerprinting |
| **Source Code (SAST)** | Local folder or public GitHub repo | Insecure code patterns, hardcoded & git-history secrets, IaC misconfigurations, Dockerfile & shell script issues, risky GitHub Actions, suspicious AI agent skills & MCP definitions |
| **Dependencies** | Local folder or public GitHub repo | Known package CVEs, malicious packages, dependency license compliance notes, CycloneDX SBOM generation |
| **Web App (DAST)** | Running web URL | Spider & passive audit, active vulnerability probing, GraphQL endpoint audit, template CVEs, hidden endpoints, XSS, SQL injection, OpenAPI fuzzing |

### Scan Profiles

| Profile | Default Tools Included | Consent Gate | Typical Runtime |
|---|---|---|---|
| **Quick** | **13 fast passive scanners:** headers, `httpx`, `sslyze`, `checkdmarc`, `Semgrep`, `Gitleaks`, `Bandit`, `Hadolint`, `ShellCheck`, `zizmor`, `Trivy`, `pip-audit`, `npm audit`, passive `ZAP` + built-in GraphQL audit | Not required | 1 – 3 min |
| **Standard** | **21 balanced release-gate scanners:** everything in Quick **+** `Nmap`, `WAFW00F`, `Checkov`, `TruffleHog`, `Grype`, `ZAP` active + 3 min AJAX spider, `Katana`, `Nuclei`, and `ffuf` | Required | 5 – 15 min |
| **Deep** | **23 exhaustive scanners:** everything in Standard **+** recursive `feroxbuster`, deep `Dalfox` XSS fuzzing, and extended `ZAP` (10 min AJAX) / `Nuclei` / `Katana` depth | Required | 20 – 60 min |

*Explicit opt-in only (off in all profiles until checked): `SQLMap`, `Schemathesis`, `OSV-Scanner`, `GuardDog`, `SkillSpector`, and `MCP Scanner`. Every default can be overridden per run on **New scan**.*

---

## Workbench Screens

ScanSeal uses the **Midnight Blueprint** design system — a dark-first indigo-slate engineering workbench with a paired **Alabaster Blueprint** light mode ([DESIGN.md](DESIGN.md), [PRODUCT.md](PRODUCT.md)) and a **collapsible desktop navigation rail** (`Expanded` / `Collapsed`, saved locally with live scan progress indicator and app version footer).

| Screen | What it delivers |
|---|---|
| **New Scan** | Balanced two-column setup: Web URL + `Local folder` / `GitHub repo` code switch with per-target-type **recent history dropdowns** (live filtering & dismiss), interactive Profile cards, live active/passive summary, **installed-only** scanner toggles (with a compact footer for uninstalled tools), and optional OpenAPI / GraphQL / authenticated-scan settings. |
| **Live Scan** | Single-viewport live monitor with pinned overall progress bar, real-time proportional severity strip, scrollable **Stages** timeline on the left, and tabbed **Findings** / **Engine log** on the right. Cancel cleanly at any point. |
| **Scans** | Unified **archive + triage + compare workbench** (`/scans` and `/scans/:id`): searchable scan archive with clickable rows, inline severity bars, and SARIF import (e.g., from CodeQL). Opening any scan displays the pinned scalloped **Inspection Seal** (`READY` / `NOT READY` / `INCOMPLETE`), a **`#id target ▾` Scan Switcher**, `Export ▾` menu, and a segmented **`Findings \| Compare`** toggle. **Findings** pairs the Dual Telemetry Strip (clickable severity filters + Scanner Coverage pills) with a numbered Priority Spine (`01`, `02`…) supporting `↑`/`↓` and `J`/`K` stepping and a docked **Finding Inspector** (`How to fix`, `Copy AI fix prompt`, `Explain with AI`, raw evidence reveal, suppression). **Compare** adds an inline Baseline Picker, coverage-loss indicator, interactive 5-tab Delta Filter Strip (`All`, `+ New`, `Changed`, `− Fixed / − Gone`, `Same`), search & severity filters, clickable severity-changed rows, and a docked inspector with a diff-context banner. |
| **Tools** | Tabbed **Scanners** and **Databases & feeds** inventory with balanced category columns, one-click install/update/remove (in the packaged desktop app), version update checks, and Trivy/Grype/EPSS/CISA KEV data management. |
| **Set Up** | Guided first-run onboarding that detects missing tools and installs selected scanners sequentially with SHA-256 verification and isolated Python virtual environments. |
| **Settings** | **Theme** (**Dark** default, **Light**, **System**), **About & Updates** (app version, runtime/OS/Python/scanner summary, manual GitHub Releases update check, one-click diagnostics copy), **Scan Defaults** (default profile, default sidebar layout, default Trivy license notes), **Storage & Data** (data folder path & open, SQLite stats, re-run guided setup, age-based scan pruning with confirmation), **Keyboard Shortcuts**, local API privacy details, and optional OpenRouter / custom OpenAI-compatible **AI help** (API keys stored in Windows Credential Manager). |

### Reading the Release Gate Verdict

| Verdict | Rule |
|---|---|
| **READY** | Zero open Critical or High findings **and** every scheduled scanner completed without errors. |
| **NOT READY** | One or more open Critical or High findings, **or** any scanner failed/timed out. |
| **INCOMPLETE** | One or more scheduled scanners were missing, or the scan was cancelled. Never displays `READY`. |

---

## Quick Start

### Option 1 — Windows Installer (Recommended)

Download **`ScanSeal-Setup.exe`** from the [latest release](https://github.com/mirceas94/ScanSeal/releases/latest) (Windows 10 / 11).

- **Per-user install** — no administrator rights required for ScanSeal itself.
- **Modular scanner selection** — choose *App and all scanners*, *App only*, or pick individual tools.
- **Prerequisite management** — installs missing runtimes only when needed (ZAP bundles Temurin 17; Python 3.13 installs strictly per-user with zero admin prompt; Git, Node.js, and WebView2 checked cleanly with a single elevation prompt for machine-wide packages).
- **Zero Python conflicts** — every pip-based scanner runs in its own isolated virtual environment under `<app>\pytools\<tool>`.
- **Clean uninstaller** — tracks and removes only what ScanSeal installed; pre-existing tools on your machine are never touched. Removing a tool (Tools screen or uninstaller) also offers to delete the data it wrote in your profile (caches, templates, settings); deleted scans are overwritten in `history.db`.

Silent unattended install:

```powershell
ScanSeal-Setup.exe /VERYSILENT /COMPONENTS="app,grp_dependency,grp_dependency\tool_trivy"
```

> Scanners are **never bundled** inside the repository or installer due to differing open-source licenses — they are fetched directly from their official publishers with pinned SHA-256 verification for standalone binaries.

### Option 2 — Run from Source

Requires **Python 3.11+** and **Node.js 20+**.

```powershell
# 1. Install backend & UI dependencies and build the frontend
python -m pip install -r requirements.txt
npm --prefix ui install
npm --prefix ui run build

# 2. Launch the desktop window (starts the local API automatically)
python -m backend.desktop
```

For hot-reloading UI development, run the API and Vite dev server separately:

```powershell
# Terminal 1 — Local API on 127.0.0.1 (prints a one-time bearer token; override with SA_API_TOKEN)
python -m backend --port 8731

# Terminal 2 — Vite dev server
npm --prefix ui run dev
```

Open `http://127.0.0.1:5173`, paste the printed token, and start scanning.

To inspect detected local scanners from the CLI:

```powershell
python -m tools.registry
```

> **Note on running from source:** One-click in-app **Install** and **Remove** buttons for pip and downloaded scanners are enabled in the packaged desktop executable (`ScanSeal.exe`), which owns `<app>\pytools\` and `<app>\bin\`. Build it locally with `packaging\build.bat`.

---

## Scanner Inventory (30 Tools)

Built-in with zero installation: **HTTP security header checks**, **built-in secret detection patterns**, and **GraphQL endpoint security audit** (introspection, GraphiQL/Playground exposure, field suggestions, tracing/verbose errors, GET queries, batching, form-encoded CSRF, and alias/directive limits whenever a GraphQL URL is provided).
Tools marked **Active** send attack payloads and require the consent gate (disabled automatically under the **Quick** profile). Tools marked **Opt-in** stay off unless explicitly enabled.

### Core Scanners

| Tool | Purpose | Phase | Active | Install Method |
|---|---|---|:---:|---|
| [Semgrep](https://semgrep.dev) | Multi-language static analysis (SAST) | Source Code | — | Isolated pip venv |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secret detection across git history (needs Git) | Source Code | — | winget |
| [Trivy](https://github.com/aquasecurity/trivy) | Dependency CVEs, secrets, and license compliance notes | Dependencies | — | winget |
| [pip-audit](https://github.com/pypa/pip-audit) | Python package vulnerability audit | Dependencies | — | Isolated pip venv |
| npm audit | Node.js dependency audit (included with Node.js) | Dependencies | — | winget |
| [Nmap](https://nmap.org) | Port and service discovery | Network | **Yes** | winget |
| [OWASP ZAP](https://www.zaproxy.org) | Web spider, AJAX spider, passive & active DAST (Java 17+) | Web App | **Yes** | winget |

<details>
<summary><strong>View all 23 extended &amp; specialist scanners</strong> (Nuclei, Bandit, Grype, Syft, sslyze, ffuf, feroxbuster, httpx, WAFW00F, checkdmarc, Checkov, Hadolint, ShellCheck, zizmor, TruffleHog, Katana, Dalfox, SQLMap, OSV-Scanner, GuardDog, Schemathesis, SkillSpector, MCP Scanner)</summary>

<br>

#### Extended Scanners

| Tool | Purpose | Phase | Active | Install Method |
|---|---|---|:---:|---|
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based CVE & misconfiguration scanner (consumes Katana URLs) | Web App | **Yes** | Pinned SHA-256 download |
| [Bandit](https://bandit.readthedocs.io) | Python static security analysis | Source Code | — | Isolated pip venv |
| [Grype](https://github.com/anchore/grype) | Vulnerability matching against SBOMs | Dependencies | — | winget |
| [Syft](https://github.com/anchore/syft) | CycloneDX SBOM generator for exports | Dependencies | — | winget |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | TLS configuration & certificate auditing | Network | — | Isolated pip venv |
| [ffuf](https://github.com/ffuf/ffuf) | Fast content & hidden-path discovery | Web App | **Yes** | winget |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Recursive content discovery | Web App | **Yes** | winget |
| [httpx](https://github.com/projectdiscovery/httpx) | Web technology & HTTP fingerprinting | Network | — | Pinned SHA-256 download |
| [WAFW00F](https://github.com/EnableSecurity/wafw00f) | Web Application Firewall fingerprinting (warns when a WAF may suppress active DAST probes) | Network | **Yes** | Isolated pip venv |
| [checkdmarc](https://github.com/domainaware/checkdmarc) | Passive DNS audit of SPF, DMARC, MTA-STS, and DNSSEC records (skips localhost/IPs) | Network | — | Isolated pip venv |

#### Specialist & Opt-In Tools

| Tool | Purpose | Phase | Active | Install Method |
|---|---|---|:---:|---|
| [Checkov](https://github.com/bridgecrewio/checkov) | Infrastructure-as-code checks (Terraform, Kubernetes, Docker, …) | Source Code | — | Isolated pip venv |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfile linting | Source Code | — | winget |
| [ShellCheck](https://www.shellcheck.net/) | Static analysis for shell scripts (`.sh`, `.bash`, `.ksh`, `.dash`) | Source Code | — | winget |
| [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions workflow security audit | Source Code | — | Isolated pip venv |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secret scanning with verification | Source Code | — | Pinned SHA-256 download |
| [Katana](https://github.com/projectdiscovery/katana) | Endpoint & parameter crawler feeding Dalfox, SQLMap, and Nuclei | Web App | **Yes** | Pinned SHA-256 download |
| [Dalfox](https://github.com/hahwul/dalfox) | Automated XSS scanner | Web App | **Yes** | Pinned SHA-256 download |
| [SQLMap](https://sqlmap.org) | SQL injection detection (**Opt-in only**, risk level 1) | Web App | **Yes** | Isolated pip venv |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Lockfile CVEs & malicious packages via `osv.dev` (**Opt-in**; sends package names/versions only) | Dependencies | — | Pinned SHA-256 download |
| [GuardDog](https://github.com/DataDog/guarddog) | Malicious npm/PyPI package heuristics (**Opt-in**; fetches listed packages from PyPI/npm) | Dependencies | — | Isolated pip venv (pinned) |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | OpenAPI schema fuzzing (**Opt-in**; read-only unless Deep profile) | Web App | **Yes** | Isolated pip venv |
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) | Static audit for AI agent skills (`SKILL.md`) & MCP servers (**Opt-in**; Python 3.12+) | Source Code | — | Isolated pip venv (hash-checked) |
| [MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | Static offline YARA & schema audit for MCP tool/prompt/resource/config JSON files (**Opt-in**; Python 3.12+) | Source Code | — | Isolated pip venv |

</details>

### Safe Tool Installation Guarantees

- **winget** installs use exact package IDs with pre-accepted agreements.
- **pip** tools install into per-tool virtual environments (`<app>\pytools\<tool>`) so they can be cleanly updated or removed.
- **Pinned downloads** (Nuclei, httpx, TruffleHog, Dalfox, Katana, OSV-Scanner) fetch a fixed release URL verified against a hardcoded **SHA-256** digest and size cap. Any mismatch is deleted immediately.
- Every install previews the exact command before running, never runs during a scan, and **Remove** only appears for copies installed by ScanSeal.

---

## Safety, Consent & Privacy

### Hard-Enforced Safety Controls

- **Target validation:** Only `http://` and `https://` targets are accepted; URLs with embedded credentials (`user:pass@host`) are rejected.
- **Passive by default:** The **Quick** profile disables all active probing tools.
- **Explicit consent gate:** Standard/Deep profiles and any enabled active tool trigger a confirmation dialog listing every active scanner; non-loopback hosts require ticking *"I own this host or have written permission to test it."*
- **Same-host enforcement:** OpenAPI and GraphQL endpoints must match the target host.
- **Authenticated scanning:** Header tokens and login-form credentials are sent exclusively to the target, masked in findings, never persisted or logged, and verified via a required logged-in marker (logout URLs are skipped).
- **XSS-safe rendering:** All attacker-influenced scanner text (titles, URLs, evidence) is escaped in the UI and in every export format; raw evidence is omitted from SARIF exports.
- **Clean process teardown:** Cancelling a scan or closing the app terminates every child scanner process via Windows Job Objects.

### Network & Privacy Ledger

ScanSeal collects **zero telemetry**. External network traffic occurs strictly on user-initiated actions:

| Action | Destination | Data Sent |
|---|---|---|
| Install / update a tool | winget sources, PyPI, GitHub Releases | Package name |
| Check for app updates | `api.github.com` | Public repository latest-release lookup only (strictly on click in Settings) |
| Check for tool updates | `api.github.com`, `pypi.org` | Public tool names only |
| Refresh vulnerability databases | Scanner publishers (Trivy, Grype, Nuclei) | None |
| Download EPSS & CISA KEV | `epss.empiricalsecurity.com`, `www.cisa.gov` | None (bulk file download) |
| Explain with AI *(off by default)* | Your configured OpenRouter or custom OpenAI-compatible host | One finding's title, location, CWE, and fix advice — **never raw evidence**. Previewed once per provider; API key stored in Windows Credential Manager. |
| Scan a public GitHub repo | `github.com`, `api.github.com` | Repository URL (cloned locally, scanned, then deleted) |
| OSV-Scanner / GuardDog *(opt-in)* | `osv.dev` / `pypi.org`, `npmjs.org` | Dependency names & versions only |
| Semgrep `--config auto` | Semgrep registry | Rule pack download |
| Active / passive scan | **Your target** | Scan requests |

---

## Architecture & Development

### Project Structure

| Path | Responsibility |
|---|---|
| `backend/` | Local FastAPI server (`127.0.0.1`), WebSocket live stream, history & diff API, report exports, tool installer/remover, `pywebview` desktop shell |
| `scanners/` | Orchestrator, phase runners, profiles, consent gate, deduplication & normalization, SQLite history store, HTML/PDF/JSON/SARIF/SBOM exporters |
| `tools/` | 30-tool registry (`tools/registry.py`), binary & venv resolution (`tools/binpath.py`), and individual adapters in `tools/adapters/` |
| `ui/` | React 19 + TypeScript + Vite 8 + Tailwind CSS v4 + Radix UI frontend (**Midnight Blueprint** workbench) |
| `packaging/` | PyInstaller spec, Inno Setup 6 installer script, `build.bat`, version parity check (`check_version.py`), icon & third-party notices generators |
| `.github/workflows/` | Automated CI (`pytest`, Ruff, UI tests/build, `npm audit`, `pip-audit`, Gitleaks, `zizmor`), CodeQL SAST, and tag-driven Windows installer releases |
| `tests/` | Python test suite (`pytest`) |
| `docs/` | Brand guidelines ([docs/brand/GUIDELINES.md](docs/brand/GUIDELINES.md)), README poster, and app icons |

### Build & Test

```powershell
# Python lint, security rules, version parity, and tests (requirements-dev.txt)
python -m ruff check backend scanners tools packaging tests
python packaging/check_version.py
python -m pytest tests

# UI unit tests, typecheck, production bundle, and dependency audit
npm --prefix ui test
npm --prefix ui run typecheck
npm --prefix ui run build
npm --prefix ui audit --omit=dev --audit-level=high
```

**Automated CI & Releases:**
- **CI** ([ci.yml](.github/workflows/ci.yml)) runs Ruff + `pytest`, UI checks + `npm audit`, `gitleaks` secret scanning across commit history, `pip-audit`, and `zizmor` workflow auditing on every push, PR, and weekly schedule.
- **CodeQL** ([codeql.yml](.github/workflows/codeql.yml)) runs `security-extended` SAST for Python and JavaScript/TypeScript.
- **Windows Release** ([release.yml](.github/workflows/release.yml)) triggers on `v*` tags (or manual dispatch) to verify version parity, compile `ScanSeal-Setup.exe` + `SHA256SUMS.txt`, and publish them to GitHub Releases.

**Build the packaged Windows executable & installer** (requires Python 3.11+, Node.js 20+, and optional [Inno Setup 6](https://jrsoftware.org/isinfo.php)):

```powershell
packaging\build.bat
```

Outputs `dist\ScanSeal\ScanSeal.exe` and (when Inno Setup 6 is present) `dist\ScanSeal-Setup.exe`.

<details>
<summary><strong>Where files are stored on Windows</strong></summary>

| Artifact | Location |
|---|---|
| Scan history database & reports | `%USERPROFILE%\.scanseal` (`history.db`; deleted scans are overwritten, not left in free pages) |
| Temporary GitHub clones | `%USERPROFILE%\.scanseal\repos` (deleted after scan & swept on startup) |
| Installed application | User-selected install directory (per-user) |
| Isolated pip tools | `<app>\pytools\<tool>` |
| SHA-256 downloaded binaries | `<app>\bin\<tool>` |
| Third-party license notices | `<app>\THIRD_PARTY_NOTICES.md` |

</details>

<details>
<summary><strong>Updating app icons &amp; brand assets</strong></summary>

Edit `packaging/icon.svg` (full Scope Seal mark) and `packaging/icon-small.svg` (16–32 px small cut), then regenerate `packaging/icon.ico` and `docs/assets/icon.png`:

```powershell
python packaging/make_icon.py
```

Keep `ui/public/favicon.svg` synced with `packaging/icon-small.svg`. Full color tokens and geometry rules live in [docs/brand/GUIDELINES.md](docs/brand/GUIDELINES.md) and [DESIGN.md](DESIGN.md).

</details>

---

## Known Limits

- **Windows only** for now (Windows 10 / 11).
- The standalone installer is not code-signed, so Windows SmartScreen may show a warning on first run.
- Antivirus can flag a scanner's download (security tools carry attack samples). If a tool's install fails with `Errno 22` or disappears, check **Windows Security → Protection history**, allow it, and install again.
- No automatic background self-updater — use **Settings → Check for app updates** (or visit [Releases](https://github.com/mirceas94/ScanSeal/releases/latest)) to download newer installers.
- Automated security scanners surface known classes of issues; a `READY` verdict is not a formal guarantee of security.

---

## License

Released under the [MIT License](LICENSE). External scanners are downloaded directly from their publishers and governed by their own licenses (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- **Nmap** — Nmap Public Source License (free to use; do not redistribute inside proprietary products).
- **Semgrep Registry** — internal business use only when using `--config auto` (do not host as a public scanning service).
- **sslyze**, **TruffleHog** (AGPL), **SQLMap**, **Hadolint**, **Git** (GPL) — invoked unmodified as separate external executables.
- **WebView2 Runtime** — Microsoft software under Microsoft terms.

*Provided "as is", without warranty of any kind. You are solely responsible for ensuring authorization before scanning any target.*
