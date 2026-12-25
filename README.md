<p align="center">
  <img src="docs/assets/poster.svg" alt="ScanSeal: a local Windows security workbench. 30 open-source scanners, one prioritized fix list, nothing leaves your machine." width="100%">
</p>

<p align="center">
  <a href="https://github.com/mirceas94/ScanSeal/releases/latest">
    <img src="https://img.shields.io/badge/Version-v0.5.0-0f172a?style=flat-square&color=38bdf8&labelColor=0b1220" alt="Version v0.5.0">
  </a>
  <a href="https://github.com/mirceas94/ScanSeal/releases/latest">
    <img src="https://img.shields.io/badge/Windows-10%20%2F%2011-0f172a?style=flat-square&logo=windows&logoColor=38bdf8&labelColor=0b1220" alt="Windows 10 / 11">
  </a>
  <img src="https://img.shields.io/badge/Scanners-30%20Open--Source-0f172a?style=flat-square&color=38bdf8&labelColor=0b1220" alt="30 open-source scanners">
  <img src="https://img.shields.io/badge/Runtime-100%25%20Local%20(127.0.0.1)-0f172a?style=flat-square&color=34d399&labelColor=0b1220" alt="100% local">
  <a href="https://github.com/mirceas94/ScanSeal/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/mirceas94/ScanSeal/ci.yml?branch=main&style=flat-square&label=CI&labelColor=0b1220" alt="CI status">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/License-MIT-0f172a?style=flat-square&color=60a5fa&labelColor=0b1220" alt="MIT License">
  </a>
</p>

<h3 align="center">
  Check your website and code for security problems before you release them.<br>
  30 trusted open-source scanners, one clear fix list, and nothing ever leaves your computer.
</h3>

<p align="center">
  <a href="#get-started-in-5-minutes">Get started</a> ·
  <a href="#understand-your-results">Read results</a> ·
  <a href="#choose-a-scan-profile">Profiles</a> ·
  <a href="#all-30-scanners">Scanners</a> ·
  <a href="#safety-and-privacy">Safety &amp; privacy</a> ·
  <a href="#troubleshooting">Troubleshooting</a> ·
  <a href="#for-developers">Developers</a>
</p>

---

> [!CAUTION]
> **Scan only what you own or have written permission to test.** Some scans send attack-like traffic. Running them against someone else's website or server can be illegal. ScanSeal asks you to confirm this before any such scan. See [Safety and privacy](#safety-and-privacy).

---

## Contents

| | Section | You will learn |
|---|---|---|
| **Start here** | [What ScanSeal does](#what-scanseal-does) | What you get from a scan |
| | [Get started in 5 minutes](#get-started-in-5-minutes) | Install, run your first scan, read the result |
| **Use ScanSeal** | [Understand your results](#understand-your-results) | Verdicts, severity, fix order, suppressing a finding |
| | [Choose a scan profile](#choose-a-scan-profile) | Quick, Standard or Deep, and which tools each runs |
| | [What gets checked](#what-gets-checked) | The four scan stages and what each looks for |
| | [The screens](#the-screens) | Every screen, keyboard shortcuts, optional AI help |
| **Scanners and trust** | [All 30 scanners](#all-30-scanners) | Every tool, what it checks, how it is installed |
| | [Safety and privacy](#safety-and-privacy) | The safety rules, and everything that leaves your PC |
| **Automate and get help** | [Command line and CI](#run-scans-from-the-command-line-or-ci) | Scans in scripts and pipelines, exit codes |
| | [Troubleshooting](#troubleshooting) | Fixes for the most common problems |
| | [Update, uninstall, your data](#update-uninstall-and-where-your-data-lives) | Updating, removing, and where files are kept |
| **Reference** | [For developers](#for-developers) | Run from source, test, build, project layout |
| | [Glossary](#glossary) | Security terms in plain language |
| | [License](#license) | ScanSeal's license and the scanners' licenses |

**More:** [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

---

<a id="what-scanseal-does"></a>

## What ScanSeal does

ScanSeal answers one question: **"Is this release safe to ship, and what should I fix first?"**

You point it at a **website**, a **folder of code**, or a **public GitHub repository**. It runs the right open-source security scanners for you, merges what they find, and gives you:

- **One verdict:** `READY`, `NOT READY`, or `INCOMPLETE`. If a scanner was missing or broke, you are told so. A broken tool never looks like a clean result.
- **One fix list, sorted by risk.** The same problem reported by three tools shows up once, with all three named. Problems that attackers are known to exploit right now come first.
- **Plain fix advice** for each finding. You can also copy a ready-made prompt for your AI coding assistant.
- **Reports** you can share: HTML, PDF, JSON, SARIF (for GitHub code scanning), and a CycloneDX SBOM.
- **Before/after comparison & posture trends** across scans of the same target or Saved Project: what is new, what is fixed, and how open findings and release-gate verdicts change over time.
- **Saved Projects & bulk triage** so repeat release-gate scans take one click and false positives can be suppressed in bulk without breaking when line numbers shift.

It runs entirely on your Windows PC. There is no account, no cloud service, and no telemetry.

---

<a id="get-started-in-5-minutes"></a>

## Get started in 5 minutes

### 1. Install

1. Download **`ScanSeal-Setup.exe`** from the [latest release](https://github.com/mirceas94/ScanSeal/releases/latest).
2. Run it. If Windows shows *"Windows protected your PC"*, click **More info → Run anyway**. The installer is not code-signed yet ([how to check the file is genuine](#windows-says-the-installer-is-unrecognized)).
3. On the **Components** page, keep **App and all scanners** unless you know you only need some of them. You can add or remove scanners later from the **Tools** screen.
4. Windows asks for administrator permission **once**, for the system-wide parts (WebView2, Java, Git, Node.js, Nmap, ZAP), and only if they are missing. ScanSeal itself installs just for your user account.

> [!NOTE]
> ScanSeal does not ship the scanners inside its installer. It downloads each one from its official publisher. Standalone downloads are checked against a fixed SHA-256 checksum before use.

### 2. Run your first scan

1. Open **ScanSeal** from the Start menu.
2. Go to **New scan**.
3. Enter what to scan:
   - **Web app address**, for example `http://localhost:3000` for an app running on your PC, or
   - **Local folder** with your source code, or
   - **GitHub repo**, a public repository URL. It is copied to a temporary folder and deleted after the scan.
4. Pick a **profile**. Start with **Quick**: it is fast and only looks, it never attacks. ([Compare profiles](#choose-a-scan-profile))
5. Click **Start scan**.

The **Live scan** screen shows each stage and each tool with its own progress bar. You can keep working in other windows. When the scan ends, ScanSeal shows a Windows notification and flashes its taskbar button. Click the notification to open the results. You can turn this off in **Settings → Scan defaults**.

### 3. Read the result

Open the scan from **Scans**. At the top is the **verdict** (see [the table below](#the-verdict)). Under it is the fix list, highest risk first. Click a finding to see where it is, why it matters, and **How to fix** it.

That's it. Fix the top items, scan again, and use **Compare** to confirm they are gone.

---

<a id="understand-your-results"></a>

## Understand your results

<a id="the-verdict"></a>

### The verdict

| Verdict | What it means | What to do |
|---|---|---|
| **READY** | No open Critical or High finding, and every scanner that should have run did run. | Ship it, and keep scanning each release. Tools only find what they look for. |
| **NOT READY** | At least one open Critical or High finding, **or** a scanner failed or timed out. | Fix the Critical and High items first, or fix the failed tool, then scan again. |
| **INCOMPLETE** | A scanner was not installed, or you cancelled the scan. ScanSeal will not call this `READY`. | Install the missing tool on the **Tools** screen, or run the scan to the end. |
| **IN PROGRESS** | The scan is still running. | Wait: the list may still change. |
| **NO RESULT** | The scan stopped with an error and kept no findings. | Check the **Engine log** on **Live scan**, then try again. |

A tool that was **skipped** on purpose (for example, a TLS check on an `http://` address, or a tool switched off for this scan) does not count against the verdict.

### Severity

| Severity | Meaning |
|---|---|
| **Critical** | Likely exploitable now, with serious impact. Fix before release. |
| **High** | Serious weakness. Fix before release. |
| **Medium** | Real weakness that needs certain conditions. Plan a fix. |
| **Low** | Minor hardening issue. |
| **Info** | Not a problem by itself. Useful context about the target. |

### How the fix list is ordered

1. Severity, Critical first.
2. Known to be exploited in the wild (on the **CISA KEV** list).
3. Higher chance of being exploited in the next 30 days (**EPSS** score).
4. Found by more scanners.
5. Then location, CVSS score, and title.

Each finding also shows its **CWE**, **CVE**, and **OWASP Top 10 (2021)** category where they apply. The [Glossary](#glossary) explains these terms.

### When a finding is not a real problem

Open a finding and click **Suppress**, or tick multiple rows (with `Shift+Click` range selection) and click **Suppress selected**. Give a reason: false positive, or accepted risk, with an optional expiry. Code and secret findings carry a line-independent fingerprint, so adding lines earlier in a file keeps the suppression intact. Suppressed findings are hidden from the default view and from exports, still counted transparently, and can be reviewed or revoked anytime under **Scans → Suppressions**.

### Scanner coverage

Next to the severity counts, **Scanner coverage** shows one pill per tool:

- **✓ tool**: it ran fine.
- **tool (skipped)**: not applicable to this target (or switched off); does not affect the verdict.
- **! tool**: it did not run (missing, failed, or timed out). Click **Inspect** for the reason and the install command.

---

<a id="choose-a-scan-profile"></a>

## Choose a scan profile

| Profile | Time | Sends attack traffic? | Use it for |
|---|---|---|---|
| **Quick** | 1–3 min | No, it only looks | A first look, everyday checks, scanning code |
| **Standard** | 5–60 min | Yes, after you confirm | Checking a release before you ship it |
| **Deep** | 20–60 min | Yes, after you confirm | A thorough audit when you have time |

<details>
<summary><strong>Exactly which tools each profile runs</strong></summary>

<br>

| Profile | Tools on by default |
|---|---|
| **Quick** (13) | Semgrep, Gitleaks, Bandit, Hadolint, ShellCheck, zizmor, Trivy, pip-audit, npm audit, httpx, sslyze, checkdmarc, passive ZAP |
| **Standard** (21) | Everything in Quick, plus Nmap, WAFW00F, Checkov, TruffleHog, Grype, active ZAP with a 3-minute AJAX spider, Katana, Nuclei, ffuf |
| **Deep** (23) | Everything in Standard, plus recursive feroxbuster, Dalfox XSS testing, and longer ZAP (10-minute AJAX spider), Nuclei and Katana runs |

Every profile also runs the built-in checks: HTTP security headers, secret patterns in code, sensitive-data response check, and a GraphQL audit when you give a GraphQL URL.

**Off unless you switch them on:** SQLMap, Schemathesis, OSV-Scanner, GuardDog, SkillSpector, MCP Scanner. You can switch any tool on or off for one scan on the **New scan** screen. Only installed tools appear there.

</details>

---

<a id="what-gets-checked"></a>

## What gets checked

A scan runs up to four stages, depending on what you give it:

```mermaid
flowchart LR
  T["Your target<br/>Web URL · Local folder · GitHub repo"] --> P1["1. Network<br/>open ports, TLS, headers, DNS"]
  P1 --> P2["2. Source code<br/>code flaws, secrets, config"]
  P2 --> P3["3. Dependencies<br/>vulnerable or malicious packages"]
  P3 --> P4["4. Web app<br/>live testing of the running site"]
  P4 --> R["One fix list<br/>verdict · coverage · reports · compare"]
```

| Stage | Needs | Looks for |
|---|---|---|
| **1. Network** | Web URL | Missing security headers, open ports and services, weak TLS or certificates, a web application firewall, email-domain protection (SPF, DMARC, MTA-STS, DNSSEC), the technology stack |
| **2. Source code** | Folder or GitHub repo | Insecure code patterns, passwords and keys in code or git history, infrastructure-as-code mistakes, Dockerfile and shell script issues, risky GitHub Actions, suspicious AI agent skills and MCP server files |
| **3. Dependencies** | Folder or GitHub repo | Packages with known vulnerabilities (CVEs), malicious packages, license notes |
| **4. Web app** | Web URL of a running site | Crawling and passive checks, active vulnerability tests, XSS, SQL injection, hidden pages, known CVE templates, GraphQL and OpenAPI testing |

You can give a URL **and** a folder in the same scan, for example your local dev server and its source code.

---

<a id="the-screens"></a>

## The screens

| Screen | What you do there |
|---|---|
| **New scan** | Load or save a **Saved Project** preset, enter the target, pick a profile, switch individual tools on or off, apply a repo's `.scanseal.toml` if detected, copy the matching `scanseal-cli` command or export `.scanseal.toml`, and add optional OpenAPI/GraphQL URLs or login settings (origin-scoped header auth with dead-token preflight across web/API scanners, or form login in ZAP). Recent targets are remembered. |
| **Live scan** | Watch a running scan: overall progress, each stage and tool with its own progress bar, findings as they arrive, and a searchable, copyable **Engine log** showing sanitized tool commands, timings, stage transitions, and handoffs. Cancel at any time. |
| **Scans** | All past scans (filterable by Saved Project) plus a **Suppressions** tab to inspect, filter, and revoke active or expiring suppressions. Open any scan to view **Findings** (with bulk suppress and exclusion disclosure), **Compare** regressions against an earlier run, or **Trends** (suppression-aware severity chart and verdict timeline). Also imports SARIF files from tools like GitHub CodeQL. |
| **Tools** | See which scanners are installed; install, update or remove them; refresh vulnerability databases and templates (Trivy, Grype, Nuclei, EPSS, CISA KEV). |
| **Settings** | Theme (dark, light, or system), default scan profile, **Scan timeouts & exclusions** (`timeout_multiplier`, per-tool overrides, and global `exclude_paths` globs), scan-finished notification on or off, storage and clean-up of old scans, update check, optional AI help, keyboard shortcuts. |

The first time you start ScanSeal, **Set up** checks which scanners are missing and installs the ones you choose.

**Keyboard shortcuts:** `↓` or `J` next finding · `↑` or `K` previous finding · `Esc` closes a drawer, menu or dialog.

**Copy AI fix prompt** in the finding drawer copies a ready-made prompt for your own coding assistant (Claude Code, Cursor, ChatGPT and so on). It is always available and does not use AI help.

No AI is involved in building it. ScanSeal fills a fixed text template with the finding's title, severity, location, scanner, rule, CWE/CVE, description and suggested fix, and puts it on your clipboard. Nothing is sent anywhere until you paste it yourself. Raw evidence is left out unless you choose to include it (cut at 4,000 characters), because it can contain secrets found on the target.

### AI help (optional, off by default)

**Explain with AI** sends one finding's title, location, CWE and fix advice (never raw evidence) to an OpenRouter or OpenAI-compatible service you set up in **Settings**. The first time, you see exactly what will be sent. Your API key is stored in Windows Credential Manager. **Test connection** in Settings tells you if the provider timed out (30 seconds; try again or pick a faster model), if a proxy or antivirus is breaking the secure connection, or if it cannot be reached at all.

---

<a id="all-30-scanners"></a>

## All 30 scanners

Tools marked **Active** send attack-like traffic. They never run without your confirmation and are off in the **Quick** profile. Tools marked **Opt-in** stay off until you switch them on.

### Core scanners

| Tool | What it checks | Stage | Active | Installed with |
|---|---|---|:---:|---|
| [Semgrep](https://semgrep.dev) | Insecure code patterns (ScanSeal's built-in rules; [add more](#use-more-semgrep-rules)) | Source code | — | Own Python environment |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Passwords and keys in git history (needs Git) | Source code | — | winget |
| [Trivy](https://github.com/aquasecurity/trivy) | Vulnerable dependencies, secrets, license notes | Dependencies | — | winget |
| [pip-audit](https://github.com/pypa/pip-audit) | Vulnerable Python packages | Dependencies | — | Own Python environment |
| npm audit | Vulnerable Node.js packages (comes with Node.js) | Dependencies | — | winget |
| [Nmap](https://nmap.org) | Open ports and services | Network | **Yes** | winget |
| [OWASP ZAP](https://www.zaproxy.org) | Crawls the site; passive and active web testing (needs Java 17+) | Web app | **Yes** | winget |

<details>
<summary><strong>Show the other 23 scanners</strong></summary>

<br>

#### Extended scanners

| Tool | What it checks | Stage | Active | Installed with |
|---|---|---|:---:|---|
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Known CVEs and misconfigurations from templates (uses Katana's URLs and httpx's detected tech tags in Standard) | Web app | **Yes** | Checked download |
| [Bandit](https://bandit.readthedocs.io) | Python security issues | Source code | — | Own Python environment |
| [Grype](https://github.com/anchore/grype) | Vulnerable dependencies | Dependencies | — | winget |
| [Syft](https://github.com/anchore/syft) | Builds the SBOM export (not a scanner) | Dependencies | — | winget |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | TLS setup and certificates | Network | — | Own Python environment |
| [ffuf](https://github.com/ffuf/ffuf) | Hidden pages and files | Web app | **Yes** | winget |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Hidden pages and files, recursively | Web app | **Yes** | winget |
| [httpx](https://github.com/projectdiscovery/httpx) | Web server and technology fingerprint (feeds detected tech tags to Nuclei in Standard) | Network | — | Checked download |
| [WAFW00F](https://github.com/EnableSecurity/wafw00f) | Detects a web application firewall, which can hide problems from active tests | Network | **Yes** | Own Python environment |
| [checkdmarc](https://github.com/domainaware/checkdmarc) | Email-domain protection: SPF, DMARC, MTA-STS, DNSSEC (skipped for localhost and IP addresses) | Network | — | Own Python environment |

#### Specialist and opt-in tools

| Tool | What it checks | Stage | Active | Installed with |
|---|---|---|:---:|---|
| [Checkov](https://github.com/bridgecrewio/checkov) | Infrastructure-as-code (Terraform, Kubernetes, Docker, …) | Source code | — | Own Python environment |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfiles | Source code | — | winget |
| [ShellCheck](https://www.shellcheck.net/) | Shell scripts (`.sh`, `.bash`, `.ksh`, `.dash`) | Source code | — | winget |
| [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions workflows | Source code | — | Own Python environment |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secrets in code and git history (runs offline with `--no-verification`; never contacts external services) | Source code | — | Checked download |
| [Katana](https://github.com/projectdiscovery/katana) | Crawls pages and parameters for Dalfox, SQLMap and Nuclei | Web app | **Yes** | Checked download |
| [Dalfox](https://github.com/hahwul/dalfox) | Cross-site scripting (XSS) | Web app | **Yes** | Checked download |
| [SQLMap](https://sqlmap.org) | SQL injection, at its lowest risk level (**Opt-in**) | Web app | **Yes** | Own Python environment |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Vulnerable and malicious packages from lockfiles (**Opt-in**; sends package names and versions to `osv.dev`) | Dependencies | — | Checked download |
| [GuardDog](https://github.com/DataDog/guarddog) | Malicious npm and PyPI packages (**Opt-in**; downloads the listed packages to inspect them and compares them with their GitHub repositories) | Dependencies | — | Own Python environment |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | Fuzzes your API from its OpenAPI file (**Opt-in**; only read-only `GET`, `HEAD` and `OPTIONS` requests, except in Deep) | Web app | **Yes** | Own Python environment |
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) | AI agent skills (`SKILL.md`) and MCP servers (**Opt-in**; needs Python 3.12+) | Source code | — | Own Python environment |
| [MCP Scanner](https://github.com/cisco-ai-defense/mcp-scanner) | MCP tool, prompt, resource and config files, offline (**Opt-in**; needs Python 3.12+) | Source code | — | Own Python environment |

</details>

**Built in, nothing to install:** HTTP security headers, secret patterns in code, sensitive-data response check, and a GraphQL audit (introspection, GraphiQL or Playground left open, field suggestions, verbose errors, GET queries, batching, CSRF through form posts, alias and directive limits).

### How tools are installed safely

- **winget** installs use exact package IDs.
- **Python tools** each get their own environment in `<app>\pytools\<tool>`, so they never conflict with each other or with your own Python.
- **Checked downloads** (Nuclei, httpx, TruffleHog, Dalfox, Katana, OSV-Scanner) come from a fixed release URL and must match a SHA-256 checksum built into ScanSeal. A file that does not match is deleted.
- **Update** on a Python tool you installed yourself adds ScanSeal's own copy and uses that one. Yours stays as it is. A checked download updates only to the version ScanSeal has a checksum for.
- You see the exact install command before it runs. Nothing installs during a scan. **Remove** only appears for copies ScanSeal installed itself.

---

<a id="safety-and-privacy"></a>

## Safety and privacy

### Safety rules ScanSeal enforces

- **Only web addresses** (`http://` and `https://`) are accepted as web targets. Addresses with a password in them (`user:pass@host`) are refused.
- **Quick only looks.** It never sends attack traffic.
- **You confirm first.** Standard, Deep, or any active tool opens a dialog listing every active scanner. For anything other than your own PC, you must tick *"I own this host or have written permission to test it."*
- **Same host only.** OpenAPI and GraphQL URLs must be on the same host as the target.
- **Logins stay private.** Header auth is sent origin-scoped to ZAP and all web/API scanners (via auto-deleted temp config files wherever supported, never followed off-host, with logout URLs excluded), and a preflight probe warns if the token returns `401`/`403` or redirects to a login page; form login is used by ZAP only. Credentials are centrally masked in findings, events, the live Engine log, errors, history, and exports, and never stored in Saved Projects or logs.
- **Scanned content is treated as hostile.** Text that comes from a target (titles, URLs, evidence) is escaped everywhere it is shown or exported. Raw evidence is left out of SARIF files.
- **Nothing is left running.** Cancelling a scan or closing the app stops every scanner process.

<a id="what-leaves-your-computer-and-when"></a>

### What leaves your computer, and when

ScanSeal has **no telemetry**. Network traffic happens only when you do one of these things:

| When you… | It contacts | It sends |
|---|---|---|
| Scan a target | **Your target** | The scan's requests |
| Scan a public GitHub repo | `github.com` | The repository URL (the copy is deleted after the scan) |
| Install or update a tool | winget sources, PyPI, GitHub Releases | The package name |
| Check for tool updates | `api.github.com`, `pypi.org` | Public tool names |
| Click **Check for app updates** | `api.github.com` | Nothing about you (a public release lookup) |
| Refresh vulnerability databases | Trivy, Grype and Nuclei publishers | Nothing (a download) |
| Download EPSS and CISA KEV data (Tools screen or CLI `--refresh-enrichment`) | `epss.empiricalsecurity.com`, `www.cisa.gov` | Nothing (a download) |
| Use **Explain with AI** *(off by default)* | The AI service you set up | One finding's title, location, CWE and fix advice, never raw evidence |
| Switch on OSV-Scanner *(opt-in)* | `osv.dev` | Dependency names and versions |
| Switch on GuardDog *(opt-in)* | `pypi.org`, `npmjs.org`, `github.com`; popular-package lists from `hugovk.github.io` and `packages.ecosyste.ms` | Dependency names and versions, and the repositories those packages name |
| Add Semgrep registry rules *(optional)* | Semgrep registry | A rule download |

---

<a id="run-scans-from-the-command-line-or-ci"></a>

## Run scans from the command line or CI

The same scan engine and the same safety checks work without the window, for scripts and CI pipelines.

ScanSeal installs `scanseal-cli.exe` next to `ScanSeal.exe` (`%LOCALAPPDATA%\Programs\ScanSeal\scanseal-cli.exe` by default) and does **not** add it to `PATH`. Open PowerShell in the project folder you want to scan and run it with `&`:

```powershell
$cli = "$env:LOCALAPPDATA\Programs\ScanSeal\scanseal-cli.exe"

# Scan the current folder; fail the build on any High or Critical finding
& $cli scan --source . --fail-on high --sarif results.sarif --no-history

# Scan a public GitHub repo and export a CycloneDX SBOM + HTML report
& $cli scan --repo https://github.com/owner/repo --sbom bom.cdx.json --html report.html

# Authenticated scan of a web app you own (never pass secrets directly on argv)
$env:SCANSEAL_AUTH_HEADER = "Authorization: Bearer <token>"
& $cli scan --target https://staging.example.com --profile standard --authorized --scope staging.example.com --auth-header-env SCANSEAL_AUTH_HEADER
```

In Command Prompt, use `"%LOCALAPPDATA%\Programs\ScanSeal\scanseal-cli.exe" scan ...`. If you open PowerShell inside the ScanSeal install folder itself, prefix the executable with `.\` (`.\scanseal-cli.exe ...`). To run `scanseal-cli` from any folder without a path, add your ScanSeal install folder to your user `PATH`.

| Option | Meaning |
|---|---|
| `--version` | Print the ScanSeal version and exit |
| `--target URL` | Web target (`http` or `https`) |
| `--source DIR` | Source folder (`.` scans your current working directory) |
| `--repo URL` | Public GitHub repository (`https://github.com/owner/repo`) |
| `--shallow` | With `--repo`: clone the latest commit only (faster, skips git history) |
| `--api-spec PATH_OR_URL` | OpenAPI definition (URL on target host or local `.json`/`.yaml` file) |
| `--graphql-url URL` | GraphQL endpoint URL on target host |
| `--licenses` | Include Trivy dependency license notes |
| `--profile` | `quick` (default), `standard`, or `deep` |
| `--enable` / `--disable TOOL` | Switch a tool on or off (repeatable) |
| `--auth-header-env VAR` | Read header auth (`Name: value`) from an environment variable |
| `--fail-on` | Exit with `1` at or above this severity: `critical`, `high` (default), `medium`, `low`, `info`, or `none` |
| `--sarif` / `--json` / `--html` / `--pdf` / `--sbom FILE` | Write findings or CycloneDX SBOM reports (`--sbom` requires `--source` or `--repo`; reports use locally cached EPSS/KEV data) |
| `--refresh-enrichment` | Download latest EPSS/KEV enrichment feeds before exporting reports |
| `--config PATH` / `--no-config` | Load an explicit `.scanseal.toml` or disable repo-local config auto-loading |
| `--no-history` | Do not record this CLI run in `%USERPROFILE%\.scanseal\history.db` |
| `--ignore-suppressions` | Ignore active false-positive / accepted-risk suppressions when computing `--fail-on` and exports |
| `--authorized` | You own the target or have written permission to test it |
| `--scope HOST` | An allowed host, such as `example.com` or `*.example.com`. Repeat for more. |
| `--allow-missing` | A missing or failed tool does not cause exit code `2` |

**Exit codes:** `0` nothing at or above `--fail-on` · `1` a finding at or above `--fail-on` · `2` the scan failed, was refused, locked by another ScanSeal process, cancelled, or a tool was missing or failed.

### Repo-local `.scanseal.toml`

Place a `.scanseal.toml` file in a repository root to share scan defaults across CI and the desktop app (**New scan** shows an **Apply repo settings** banner when detected):

```toml
version = 1
profile = "standard"
fail_on = "high"
licenses = false
scope = ["staging.example.com"]
exclude_paths = ["tests/fixtures/**", "vendor/**"]   # merged with Settings exclusions; disclosed in Results & reports

[tools]
osv-scanner = true
feroxbuster = false
```

Explicit CLI flags always override `.scanseal.toml`. For safety, `.scanseal.toml` is capped at 64 KB, must stay inside the repository (no escaping symlinks), and can never set `authorized = true` or supply credentials.

<a id="use-more-semgrep-rules"></a>

### Use more Semgrep rules

By default Semgrep uses ScanSeal's built-in rule file, `configs/semgrep.yml`. It covers common injection and unsafe-code patterns in Python and JavaScript/TypeScript. To add Semgrep registry rules or your own, set the `SEMGREP_RULES` environment variable before starting ScanSeal:

```powershell
$env:SEMGREP_RULES = "p/owasp-top-ten"
```

Registry rules are downloaded from Semgrep and come with [Semgrep's own license terms](#license).

---

<a id="troubleshooting"></a>

## Troubleshooting

<a id="windows-says-the-installer-is-unrecognized"></a>

### Windows says the installer is unrecognized

The installer is not code-signed yet, so SmartScreen shows *"Windows protected your PC"*. Click **More info → Run anyway**. To confirm you have the genuine file, compare its checksum with `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\ScanSeal-Setup.exe -Algorithm SHA256
```

### A tool shows "! missing" or "failed"

Open the scan, click **Inspect** next to **Scanner coverage**, and read the reason. For a missing tool (including broken external shims), install a clean copy from the **Tools** screen. A failed tool's error is also in the **Engine log** on **Live scan**.

### A tool install fails or the tool disappears

Antivirus software sometimes blocks security tools, because they contain attack test data. If an install fails with `Errno 22`, or a tool vanishes after installing, open **Windows Security → Protection history**, allow the item, and install again.

If the installer ends with "these tools could not be installed", each tool is listed with a command to install it by hand. You can also install it later from the **Tools** screen. The setup log (`%TEMP%\Setup Log *.txt`) shows the error for each failed tool.

### The window is blank or does not open

ScanSeal needs the **Microsoft Edge WebView2 Runtime**. The installer adds it, and the app tells you if it is missing. You can also install it from [Microsoft](https://developer.microsoft.com/microsoft-edge/webview2/).

### ZAP does not start

ZAP needs **Java 17 or newer**. The installer adds Java when it is missing. If you removed Java, reinstall ZAP from the **Tools** screen.

### No notification when a scan finishes

Notifications appear only in the installed app, and only when the ScanSeal window is not in front. Check that **Notify me when a scan finishes** is ticked in ScanSeal's **Settings → Scan defaults**, and that notifications for ScanSeal are on in **Windows Settings → System → Notifications**. With the setting on, the taskbar button flashes even when Windows notifications are off.

### Still stuck?

Copy your system details from **Settings → About & updates → Copy diagnostics**, then open a [bug report](https://github.com/mirceas94/ScanSeal/issues/new/choose). The diagnostics never include tokens, keys, paths or scan targets. For a security problem in ScanSeal itself, follow [SECURITY.md](SECURITY.md) instead.

---

<a id="update-uninstall-and-where-your-data-lives"></a>

## Update, uninstall, and where your data lives

**Update:** click **Settings → About & updates → Check for app updates**, or download the newest installer from [Releases](https://github.com/mirceas94/ScanSeal/releases/latest) and run it over your current install. Your scans and settings are kept. ScanSeal never updates itself in the background.

**Uninstall:** go to **Windows Settings → Apps → ScanSeal → Uninstall**. It removes only what ScanSeal installed; tools you had before are never touched. When you remove a tool, ScanSeal also offers to delete the data that tool wrote (caches, templates, settings).

<details>
<summary><strong>Where files are stored</strong></summary>

<br>

| What | Where |
|---|---|
| Scan history | `%USERPROFILE%\.scanseal\history.db` (deleted scans are overwritten, not just unlinked) |
| Temporary scan output | `%USERPROFILE%\.scanseal\output` (working JSON deleted when a scan ends; exported reports save wherever you choose) |
| ZAP working directory | `%USERPROFILE%\.scanseal\zap` |
| Reused local API port | `%USERPROFILE%\.scanseal\port` |
| EPSS and CISA KEV data | `%USERPROFILE%\.scanseal\enrich.db` |
| AI help settings (no keys) | `%USERPROFILE%\.scanseal\ai.json` |
| Custom timeouts and path exclusions | `%USERPROFILE%\.scanseal\settings.json` |
| Window settings (theme, recent targets) | `%USERPROFILE%\.scanseal\webview` |
| Window size, position and maximized state | `%USERPROFILE%\.scanseal\window.json` |
| Temporary GitHub copies | `%USERPROFILE%\.scanseal\repos` (deleted after each scan, and swept at startup) |
| The app | `%LOCALAPPDATA%\Programs\ScanSeal` by default, or the folder you chose during install (per-user) |
| Command-line scanner | `<app>\scanseal-cli.exe` (not added to `PATH`) |
| Python-based tools | `<app>\pytools\<tool>` |
| Downloaded tools | `<app>\bin\<tool>` |
| Third-party license notices | `<app>\THIRD_PARTY_NOTICES.md` |
| AI API keys | Windows Credential Manager |

</details>

<details>
<summary><strong>Unattended install for IT admins</strong></summary>

<br>

```powershell
.\ScanSeal-Setup.exe /VERYSILENT /COMPONENTS="app,grp_dependency,grp_dependency\tool_trivy"
```

Add `/LOG=C:\scanseal-setup.log` to write an install log.

</details>

### Known limits

- Windows 10 and 11 only.
- The installer is not code-signed yet.
- Scanners find known kinds of problems. A `READY` verdict is a strong signal, not a guarantee that the software is secure.

---

<a id="for-developers"></a>

## For developers

### Run from source

Requires **Python 3.11+** and **Node.js 20.19+** (22 or newer recommended).

```powershell
# 1. Install dependencies and build the interface
python -m pip install -r requirements.txt
npm --prefix ui install
npm --prefix ui run build

# 2. Open the desktop window (starts the local API too)
python -m backend.desktop
```

For live-reloading interface work, run the API and the Vite dev server separately:

```powershell
# Terminal 1: local API on 127.0.0.1 (prints a one-time token; set SA_API_TOKEN to choose it)
python -m backend --port 8731

# Terminal 2: Vite dev server (forwards /api to port 8731)
npm --prefix ui run dev
```

Open `http://127.0.0.1:5173` and paste the printed token. To run a CLI scan from source, use `python -m backend scan ...`; to list the scanners found on your machine, run `python -m tools.registry`.

> [!NOTE]
> The in-app **Install** and **Remove** buttons for Python and downloaded tools work only in the packaged `ScanSeal.exe`, which owns `<app>\pytools` and `<app>\bin`. Build it with `.\packaging\build.bat`.

### Test

```powershell
# Python: lint, version check, tests (pip install -r requirements-dev.txt)
python -m ruff check backend scanners tools packaging tests
python packaging/check_version.py
python -m pytest tests -q

# Interface: tests, typecheck, production build, dependency audit
npm --prefix ui test
npm --prefix ui run typecheck
npm --prefix ui run build
npm --prefix ui audit --omit=dev --audit-level=high
```

### Build the app and installer

```powershell
.\packaging\build.bat
```

This creates `dist\ScanSeal\ScanSeal.exe` and `dist\ScanSeal\scanseal-cli.exe`, plus `dist\ScanSeal-Setup.exe` when [Inno Setup 6](https://jrsoftware.org/isinfo.php) is installed. Tools you installed into `dist\ScanSeal` are kept across rebuilds.

### Project layout

| Path | What it holds |
|---|---|
| `backend/` | Local FastAPI server on `127.0.0.1`, live scan stream, cross-process scan lock, history and compare API, report exports, tool installer and remover, the `pywebview` desktop window, the command-line scan |
| `scanners/` | Scan orchestrator, stages, profiles, `.scanseal.toml` loader, consent gate, centralized secret scrubbing, de-duplication, SQLite history, HTML/PDF/JSON/SARIF/SBOM exporters |
| `tools/` | Registry of the 30 tools (`tools/registry.py`), binary lookup (`tools/binpath.py`), one adapter per tool in `tools/adapters/` |
| `ui/` | React 19, TypeScript, Vite 8, Tailwind CSS 4, Radix UI |
| `packaging/` | PyInstaller spec (`ScanSeal.exe` + `scanseal-cli.exe`), CLI entry point, Inno Setup script, `build.bat`, version check, icon and license-notice generators |
| `configs/` | Built-in Semgrep rules |
| `tests/` | Python tests (`pytest`) |
| `docs/` | Brand guidelines ([docs/brand/GUIDELINES.md](docs/brand/GUIDELINES.md)), README poster, icons |

### CI and releases

- **[CI](.github/workflows/ci.yml)** runs on every push, pull request, and weekly: Ruff, `pytest`, UI tests and build, `npm audit`, `pip-audit`, Gitleaks over the commit history, and `zizmor` on the workflows.
- **[CodeQL](.github/workflows/codeql.yml)** runs `security-extended` analysis of Python and TypeScript.
- **[Release](.github/workflows/release.yml)**: pushing a `v*` tag checks that all version numbers match, builds and smoke-tests `ScanSeal.exe`, `scanseal-cli.exe`, `ScanSeal-Setup.exe`, and `SHA256SUMS.txt`, and publishes them to GitHub Releases.

<details>
<summary><strong>Update the app icons</strong></summary>

<br>

Edit `packaging/icon.svg` (full mark) and `packaging/icon-small.svg` (16–32 px), then regenerate `packaging/icon.ico` and `docs/assets/icon.png`:

```powershell
python packaging/make_icon.py
```

Keep `ui/public/favicon.svg` in sync with `packaging/icon-small.svg`. Colours and geometry rules are in [docs/brand/GUIDELINES.md](docs/brand/GUIDELINES.md).

</details>

The [CHANGELOG](CHANGELOG.md) lists what changed in each release.

---

<a id="glossary"></a>

## Glossary

| Term | Meaning |
|---|---|
| **SAST** | Static testing: reading source code for flaws without running it. |
| **DAST** | Dynamic testing: probing a running website from the outside, the way an attacker would. |
| **Active scan** | A scan that sends attack-like requests. Needs your permission and the target owner's. |
| **Passive scan** | A scan that only looks at normal responses. |
| **CVE** | A public ID for one known vulnerability, such as `CVE-2024-3094`. |
| **CWE** | A category of weakness, such as `CWE-79` (cross-site scripting). |
| **CVSS** | A 0–10 score for how severe a vulnerability is. |
| **EPSS** | The estimated chance that a vulnerability is exploited in the next 30 days. |
| **CISA KEV** | The US government's list of vulnerabilities known to be exploited right now. |
| **OWASP Top 10** | The ten most critical web application risk categories (2021 edition). |
| **SBOM** | Software bill of materials: a list of every package your software uses. |
| **SARIF** | A standard file format for scan results, read by GitHub code scanning and many editors. |
| **XSS** | Cross-site scripting: an attacker's script running in your users' browsers. |
| **SQL injection** | An attacker's input changing your database queries. |

---

<a id="license"></a>

## License

ScanSeal is released under the [MIT License](LICENSE). The scanners it installs are downloaded from their publishers and keep their own licenses (details in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)):

- **Nmap**: Nmap Public Source License. Free to use; do not redistribute it inside a proprietary product.
- **Semgrep registry rules** (only if you add them with `SEMGREP_RULES`): internal use only; do not offer them as a public scanning service.
- **sslyze**, **TruffleHog** (AGPL), **SQLMap**, **Hadolint**, **Git** (GPL): run unmodified as separate programs.
- **WebView2 Runtime**: Microsoft software under Microsoft's terms.

*Provided "as is", without warranty of any kind. You are responsible for having permission before you scan any target.*
