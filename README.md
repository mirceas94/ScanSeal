<p align="center">
  <img src="docs/assets/poster.svg" alt="Security Agent: a local Windows security scanner. 26 open-source tools, one fix list, nothing leaves your machine." width="100%">
</p>

# Security Agent

Security Agent is a Windows desktop app that scans **your own** web apps, source code and dependencies. It runs well-known
open-source security tools, merges what they find into **one de-duplicated list** with CWE, OWASP Top 10 2021 and CVSS, and
tells you **what to fix first**. Everything runs on your computer. There is no account, no cloud and no telemetry.

It is made for developers and small teams who want to ask "is my app OK before I release it?" without learning 26 tools.

> **Use it only on systems you own or have written permission to test.** Port scans and active web scans send attack
> traffic and can be illegal against systems you do not control. See [Safety and consent](#safety-and-consent).

## Contents

- [What it does](#what-it-does) · [Screens](#screens) · [Install](#install) · [Run from source](#run-from-source)
- [Your first scan](#your-first-scan) · [Profiles](#profiles) · [Reading the results](#reading-the-results)
- [Every tool, one by one](#every-tool-one-by-one) · [Safety and consent](#safety-and-consent) · [Privacy](#privacy-what-leaves-your-computer)
- [Where files go](#where-files-go) · [Build and test](#build-and-test) · [Project layout](#project-layout) · [Limits](#known-limits) · [License](#license)

## What it does

A scan has up to four phases. Each phase runs the tools that are installed and switched on.

| Phase | Looks at | Finds |
|-------|----------|-------|
| **Network** | A web address | Missing security headers, open ports and services, weak TLS, the technology behind the site |
| **SAST** (code) | A source folder or a public GitHub repository | Insecure code patterns, hard-coded secrets, secrets in git history, infrastructure-as-code mistakes, Dockerfile problems, risky GitHub Actions, suspicious AI agent skills |
| **Dependencies** | The same folder or repository | Known CVEs in packages, malicious packages, licence notes |
| **DAST** (running app) | A web address | Spider and passive scan, active scan, known CVEs and misconfigurations, hidden paths, XSS, SQL injection, API fuzzing |

What you get back:

- **One list.** The same problem reported by two tools appears once, with the tools that agree on it.
- **A fix order.** "Fix first" groups findings by the fix they need, so one change can clear many findings.
- **An honest verdict.** A tool that is missing, failed or timed out is shown as such. It never looks like "0 findings".
- **Exploit context.** Findings with a CVE show the CISA known-exploited flag and the EPSS chance of exploitation, when you download that data.
- **History.** Every scan is stored, can be compared with an older one (new, fixed, unchanged) and exported.

## Screens

| Screen | What it is for |
|--------|----------------|
| **Set up** | First run. Shows which tools are missing and installs them with one click. |
| **New scan** | Four parts: Target, Profile, Tools, Advanced (API definition, GraphQL, login). Nothing starts until you confirm. |
| **Scan** | Live progress per phase and per tool. A scan can be cancelled. |
| **Results** | The certificate: verdict, defects by grade, what was not tested, the fix order and every finding. |
| **History** | Past scans, compare two scans, import a SARIF file, delete a scan. |
| **Tools** | Installed version of every tool, install, update and remove, vulnerability database refresh, EPSS and KEV data. |
| **Settings** | Theme (light, dark or system), the local API address and token, and optional AI help (see [Privacy](#privacy-what-leaves-your-computer)). |

Every finding also has a **Copy fix prompt** button: a ready-made prompt for your own AI assistant. It is only copied, never sent,
and the evidence (which can hold secrets) is added only if you tick it.

The look is called **Inspection Certificate**: every scan ends as a test certificate with a verdict, the defects by grade and
what was not tested. The design rules are in [DESIGN.md](DESIGN.md), the product rules in [PRODUCT.md](PRODUCT.md).

## Install

Security Agent is Windows only (Windows 10 or 11). Download `SecurityAgent-Setup.exe` from the [latest release](https://github.com/mirceas94/Security-Agent/releases/latest), or build it yourself, or run from source.

**Build the installer** (needs Python 3.11+, Node.js 20+, and [Inno Setup 6](https://jrsoftware.org/isinfo.php) for the installer step):

```bash
packaging\build.bat
```

The build writes `dist\SecurityAgent\SecurityAgent.exe` (a folder build, about 56 MB) and, when Inno Setup is found,
`dist\SecurityAgent-Setup.exe`. The installer:

- installs for the current user (no administrator rights for the app itself);
- lets you choose **App and all scanners**, **App only**, or pick tools one by one;
- checks and installs, only when missing, the programs the scanners need: Java (ZAP brings its own Temurin 17, so no second Java is
  installed), Python 3.13 (the pip tools), Git (Gitleaks), Node.js (npm audit) and the WebView2 runtime (the app window).
  Windows asks for permission **once** for all the machine-wide ones (Git, Node.js, Nmap, ZAP). The installer window stays
  responsive while it works, and Setup writes a log you can open from `%TEMP%` if something fails;
- gives each pip tool its **own virtual environment** under the app folder, so tools never clash with your own Python;
- **uninstalls what it added, and only that.** The uninstaller shows one checklist: the scanners the app installed, the programs
  other software may use (Git, Node.js, Npcap, Java, Python; leave them unticked if unsure) and your data (scan history, reports,
  settings). Anything that was on the computer before Security Agent is never listed and stays.

A silent install is supported:

```bash
SecurityAgent-Setup.exe /VERYSILENT /COMPONENTS="app,grp_dependency,grp_dependency\tool_trivy"
```

The scanners are **never bundled** inside Security Agent (their licences differ). They are downloaded from their publishers
and run as separate programs. See [License](#license).

## Run from source

You need Python 3.11+ and Node.js 20+. The API and the UI run as two processes, or the desktop window starts the API for you.

```bash
python -m pip install -r requirements.txt
```

```bash
npm --prefix ui install
```

```bash
npm --prefix ui run build
```

Open the desktop window (it starts the API itself and shows the built UI):

```bash
python -m backend.desktop
```

Or run them separately, which is handy while developing. The API listens on `127.0.0.1` only and prints a bearer token at
startup (set `SA_API_TOKEN` to choose your own):

```bash
python -m backend --port 8731
```

```bash
npm --prefix ui run dev
```

Open http://127.0.0.1:5173, paste the token and choose **New scan**.

To see which tools the app finds on your computer:

```bash
python -m tools.registry
```

## Your first scan

1. Open **Set up** and install the tools you want. Each missing tool is named in the results, so a gap is never hidden.
2. Open **New scan**.
3. **Target.** Enter a web address (`http://127.0.0.1:8000`), a source folder, a public GitHub repository, or any mix of them.
4. **Profile.** Pick Quick to start. Active profiles ask for confirmation.
5. **Tools.** Leave the defaults, or switch single tools on and off. The line next to the title tells you how many are on and how many are not installed.
6. **Advanced** (web apps only). Add an OpenAPI definition, a GraphQL endpoint, or scan while logged in with a header or a login form.
7. Press **Start scan** (or **Review and start** when consent is needed). Watch the live progress, then open the **Results**.

## Profiles

| Profile | Port scan (Nmap) | ZAP | Typical time |
|---------|------------------|-----|--------------|
| **Quick** | off | spider and passive scan only. Active tools are off. | 1 to 3 min |
| **Standard** | on | spider, AJAX spider (3 min), passive and active scan | 5 to 20 min |
| **Deep** | on | longer AJAX spider (10 min) and a longer active scan | up to 1 hour |

Quick is passive: it does not port scan and does not attack. Standard and Deep actively probe the target.

## Reading the results

**Verdict.** The certificate has three verdicts:

| Verdict | When |
|---------|------|
| **READY** | No Critical or High defect, and every tool ran. |
| **NOT READY** | Any Critical or High defect, or a tool that failed. |
| **INCOMPLETE** | A tool was missing or the scan was cancelled. It never reads READY. |

**Grades.** Critical, High, Medium, Low, Info. Severity is never shown by colour alone.

**Each finding** has a title, where it is, evidence, a fix, and the identifiers it maps to (CWE, CVE, OWASP Top 10 2021, CVSS).
Evidence can contain secrets, so it is never exported to SARIF.

**Suppress.** You can suppress a finding (for example a false positive). It stays recorded and can be restored.

**Tool status.** Every tool shows one of: `ok`, `missing`, `failed`, `timeout`, `skipped`.

**Exports.** From the Results screen: HTML report, PDF (printed by headless Edge or Chrome, so no extra dependency), JSON,
SARIF (works with GitHub code scanning) and a CycloneDX SBOM (made by Syft, from the source folder).

## Every tool, one by one

Tools marked **active** send attack traffic and need the consent gate. Tools marked **off** only run when you switch them on.
"Installed with" says how the app gets the tool. Winget tools may show a Windows permission prompt.

### Core

| Tool | What it does | Phase | Active | Installed with |
|------|--------------|-------|--------|----------------|
| [Semgrep](https://semgrep.dev) | Static code analysis with rules for many languages | SAST | no | pip |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | Secrets in the git history (needs Git) | SAST | no | winget |
| [Trivy](https://github.com/aquasecurity/trivy) | Dependency CVEs, secrets and licence notes | Dependencies | no | winget |
| [pip-audit](https://github.com/pypa/pip-audit) | Python dependency audit | Dependencies | no | pip |
| npm audit | Node dependency audit (comes with Node.js) | Dependencies | no | winget |
| [Nmap](https://nmap.org) | Port and service scan | Network | **yes** | winget |
| [OWASP ZAP](https://www.zaproxy.org) | Web spider, AJAX spider, passive and active scan (needs Java 17+) | DAST | **yes** | winget |

Built in, no install needed: security header checks and the built-in secret patterns.

### More scanners

| Tool | What it does | Phase | Active | Installed with |
|------|--------------|-------|--------|----------------|
| [Nuclei](https://github.com/projectdiscovery/nuclei) | Template-based CVE and misconfiguration scan. Also tests the pages Katana found. | DAST | **yes** | pinned download |
| [Bandit](https://bandit.readthedocs.io) | Python static analysis | SAST | no | pip |
| [Grype](https://github.com/anchore/grype) | Vulnerability matching from an SBOM | Dependencies | no | winget |
| [Syft](https://github.com/anchore/syft) | Builds the SBOM for the export (not part of the scan itself) | Dependencies | no | winget |
| [sslyze](https://github.com/nabla-c0d3/sslyze) | TLS and certificate weaknesses | Network | no | pip |
| [ffuf](https://github.com/ffuf/ffuf) | Content discovery (hidden paths) | DAST | **yes** | winget |
| [feroxbuster](https://github.com/epi052/feroxbuster) | Recursive content discovery | DAST | **yes** | winget |
| [httpx](https://github.com/projectdiscovery/httpx) | Fingerprints the technology behind the site | Network | no | pinned download |

### Specialist tools

| Tool | What it does | Phase | Active | Installed with |
|------|--------------|-------|--------|----------------|
| [Checkov](https://github.com/bridgecrewio/checkov) | Infrastructure-as-code checks (Terraform, Kubernetes, Docker, ...) | SAST | no | pip |
| [Hadolint](https://github.com/hadolint/hadolint) | Dockerfile linting | SAST | no | winget |
| [zizmor](https://github.com/zizmorcore/zizmor) | GitHub Actions workflow audit | SAST | no | pip |
| [TruffleHog](https://github.com/trufflesecurity/trufflehog) | Secret detection with verification | SAST | no | pinned download |
| [Katana](https://github.com/projectdiscovery/katana) | Crawler: finds pages and parameters on the target host for Dalfox, SQLMap and Nuclei | DAST | **yes** | pinned download |
| [Dalfox](https://github.com/hahwul/dalfox) | XSS scanner | DAST | **yes** | pinned download |
| [SQLMap](https://sqlmap.org) | SQL injection testing. Explicit opt-in only. | DAST | **yes** | pip |
| [OSV-Scanner](https://github.com/google/osv-scanner) | Lockfile CVEs and malicious packages from osv.dev. **Off by default.** Sends package names and versions to osv.dev, no source code. | Dependencies | no | pinned download |
| [GuardDog](https://github.com/DataDog/guarddog) | Suspicious npm and PyPI packages (install scripts, data theft, obfuscation). **Off by default.** Downloads every package named in `requirements.txt` or `package.json` from pypi.org or npmjs.org. | Dependencies | no | pip (pinned to 2.10.0) |
| [Schemathesis](https://github.com/schemathesis/schemathesis) | API fuzzing from the OpenAPI definition you give the scan. **Off by default.** Many generated requests; read-only methods unless the Deep profile. | DAST | **yes** | pip |
| [SkillSpector](https://github.com/NVIDIA/SkillSpector) | AI agent skills and MCP servers: prompt injection, data theft, supply-chain tricks. **Off by default.** Static checks only (no AI model, no API key). Runs only when a folder holds a `SKILL.md`. Needs Python 3.12+. | SAST | no | pip (pinned, hash-checked) |

The Quick profile switches every active tool off unless you switch one on yourself.

### How tools are installed safely

- **winget** packages use their exact ID, with agreements accepted and no prompts of their own.
- **pip** tools go into a private virtual environment per tool. The app can update and remove them.
- **Pinned downloads** (Nuclei, httpx, TruffleHog, Dalfox, Katana, OSV-Scanner) come from one fixed GitHub release file with a known
  SHA-256 and a size limit. The URL never comes from the network or from you. A different file is refused.
- The **Tools** screen shows the exact command before it runs. Nothing is installed or updated during a scan.
- **Remove** appears only for a copy the app installed itself, never for one you installed.

## Safety and consent

The app enforces these rules; they are not just advice.

- Only `http://` and `https://` targets are accepted. A web address with a user name or password in it is refused.
- The Quick profile never sends attack traffic.
- Standard and Deep, and any active tool you switch on, ask for confirmation. For any host other than `localhost` or `127.0.0.1`
  you must tick **"I'm authorized to test this target"**. The dialog lists the active tools that will run.
- An OpenAPI or GraphQL address must be on the same host as the target.
- A scan stops cleanly on cancel, and child programs are stopped when the app closes.
- Scan text (titles, evidence, URLs) can be controlled by an attacker, so it is always escaped when shown or put in a report.

**Scanning while logged in.** Give a header (`Authorization: Bearer ...`) or a login form. The secret is sent only to the target,
is never stored, logged or put in a report, and is masked in findings. You must also give a "logged-in text", so a failed login
is reported instead of passing as a clean scan. URLs that look like log-out links are not requested.

## Privacy: what leaves your computer

The app itself sends nothing about you. These actions contact the internet, and only when you start them or switch them on:

| Action | Contacts | Sends |
|--------|----------|-------|
| Install or update a tool | winget sources, PyPI, GitHub releases | the package name |
| Check for tool updates (button) | api.github.com, pypi.org | each tool's public name |
| Refresh vulnerability databases (button) | the tool publishers | nothing about your scans |
| Download EPSS and CISA KEV (button) | epss.empiricalsecurity.com, www.cisa.gov | nothing; one file each |
| AI explanation (off until you set it up in Settings) | the provider you chose: OpenRouter, or an OpenAI-compatible address of your own | one finding's title, location, CWE and advice, never its evidence. The app asks once per provider and shows the exact text first. The API key is kept in the Windows Credential Manager and removed when you uninstall. |
| Scan a GitHub repository | github.com, api.github.com (size check) | the repository address |
| OSV-Scanner (off by default) | osv.dev | package names and versions |
| GuardDog (off by default) | pypi.org, npmjs.org, github.com | package names |
| Semgrep `--config auto` | the Semgrep registry | a rule download request |
| The scan itself | **your target** | the scan traffic |

There is no telemetry. The API listens on `127.0.0.1` and needs the bearer token.

## Where files go

| What | Where |
|------|-------|
| History database, reports | `%USERPROFILE%\.security-agent` (`history.db` inside) |
| GitHub clones (temporary) | `%USERPROFILE%\.security-agent\repos` (deleted when the scan ends, and swept on startup) |
| The app | the folder you chose in the installer (per user) |
| Pip tools | `<app folder>\pytools\<tool>` |
| Downloaded tools | `<app folder>\bin\<tool>` |
| Notices | `THIRD_PARTY_NOTICES.md`, installed next to the app |

The uninstaller removes only the sub-folders the app made, never the whole folder you chose.

## Build and test

```bash
python -m pytest tests
```

Python tests are scripts: run all with `python -m pytest tests` (one file is one test item), or one with `python tests/<file>.py`.
pytest is in `requirements-dev.txt`.

```bash
npm --prefix ui test
```

```bash
npm --prefix ui run typecheck
```

To change the app icon, edit `packaging/icon.svg` (full mark) and `packaging/icon-small.svg` (simplified cut for 16 to 32 px), then run
`python packaging/make_icon.py` (needs Pillow and Edge). It writes `packaging/icon.ico` and `docs/assets/icon.png`. Copy `icon-small.svg`
to `ui/public/favicon.svg` too, and update the mark in `docs/assets/poster.svg`. The logo kit, colours and rules are in `docs/brand/GUIDELINES.md`.

## Project layout

| Folder | What is in it |
|--------|---------------|
| `backend/` | Local FastAPI API: scans, live event stream, history, reports, tool install and removal, desktop window |
| `scanners/` | Orchestrator, phase scanners, scan config and profiles, consent gate, normalisation, history, exports |
| `tools/` | Tool registry (the list above), binary lookup, one adapter per tool in `tools/adapters/` |
| `ui/` | React web UI (Vite, Tailwind, Radix) |
| `packaging/` | PyInstaller spec, Inno Setup installer, notices generator, icon |
| `tests/` | Python tests |
| `docs/` | Poster and icon used by this README |

Adding a tool means one `ToolSpec` in `tools/registry.py` and one adapter in `tools/adapters/` that turns the tool's output into findings.

The demo scripts in the repository root are legacy and will be removed.

## Known limits

- Windows only for now. Linux packaging is planned but deferred.
- The installer is not code-signed, so Windows SmartScreen may warn about it.
- No automatic app update check: download a newer installer from the releases page.
- Scheduled scans and notifications are planned, not built.
- A scanner finds known problems. It cannot prove an app is secure, and a READY verdict is not a guarantee.

## License

Security Agent is released under the [MIT License](LICENSE). It runs other programs that have their own terms. They are downloaded
on your computer, not shipped in this repository or the installer. The ones to know about:

- **Nmap** uses the Nmap Public Source License: free to use, but it may not be redistributed inside proprietary products.
- **Semgrep**'s registry rules (used by `--config auto`) are for your own internal business use only. Do not host this app as a
  scanning service for others and do not copy the rules.
- **sslyze** and **TruffleHog** (AGPL), **SQLMap**, **Hadolint** and **Git** (GPL) are used unmodified, as separate programs.
- The **WebView2 Runtime** (shows the app window) is Microsoft software under Microsoft's own terms.

The full list, with each licence text, is in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) (also installed next to the app).

**Disclaimer.** The software is provided "as is", without warranty. You are responsible for having permission to scan a target.
