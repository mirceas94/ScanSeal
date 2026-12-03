# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

(A React UI rendered in a pywebview desktop window on Windows. The design language is web, not native Windows.)

## Stack

FastAPI backend (local only, bound to 127.0.0.1) streaming scan events over WebSocket; React + Vite + Tailwind + shadcn UI; pywebview window; packaged with PyInstaller.
## Users

Developers and small teams scanning their own web apps and source code before a release. They are not security specialists. Their job: run a scan, understand what is wrong, and know what to fix first. They read findings to act on them, not to write a pentest report.

## Product Purpose

ScanSeal runs real open-source security tools against a web target and/or a source folder, merges what they find into one deduplicated list, and tells the user what to fix. Success: a developer goes from "is my app OK?" to a short, ordered fix list without learning each tool.

## Positioning

Runs locally on Windows: 30 real open-source tools (ZAP, Nuclei, Semgrep, Trivy, Grype, Gitleaks, TruffleHog, ShellCheck, WAFW00F, checkdmarc, ffuf, Dalfox, SQLMap, SkillSpector, Cisco MCP Scanner and others) plus built-in HTTP headers, secrets, and GraphQL endpoint checks, behind one consent gate, with deduplicated results. Nothing leaves the machine. The app never bundles external scanners; it detects them and manages isolated per-tool installs and clean removal.

## Operating Context

- Inputs: a web target URL (http/https) and/or a local source folder or public GitHub repository (each with per-type recent target history dropdowns); a tiered profile (Quick = 13 fast passive scanners, Standard = 21 balanced release-gate scanners, Deep = 23 exhaustive scanners including recursive discovery & deep XSS — configurable default in Settings); optional toggles for installed scanners and default Trivy license notes; optional OpenAPI spec, GraphQL endpoint, and authenticated-scan settings (header token or login form).
- Active probing of a non-loopback host requires the user to confirm they own it or may test it; SQLMap is explicit opt-in only.
- Scans take from about 1 minute (Quick) to an hour (Deep) and stream progress per phase and per tool; they can be cancelled.
- Each tool reports a status: ok, missing, failed, timeout, skipped. A missing tool must never look like "0 findings".
- Outputs: findings with severity (Critical, High, Medium, Low, Info), location, evidence, remediation, CWE/CVE/OWASP ids; exports as HTML, PDF, JSON, SARIF, and a CycloneDX SBOM; unified Scans archive with inline Findings and interactive Compare (new, severity-changed, fixed/gone, unchanged) and age-based local pruning; manual on-click app & tool update checks.

## Capabilities and Constraints

- Windows only.
- Local only: the API listens on 127.0.0.1; no cloud, no accounts, no telemetry.
- Secrets (auth headers, passwords) never appear in logs, history, or findings.
- Scan text (titles, evidence, URLs) is attacker-influenced and must always be escaped when rendered.
- UI language: English.

## Evidence on Hand

- Real scan output from the demo app (`127.0.0.1:8766`) and the adapter test fixtures in `tests/`.
- No customers, testimonials, or benchmarks exist; do not invent any.

## Product Principles

1. Tell the user what to fix first, not just what was found.
2. Never hide a failure: a missing or failed tool is shown as such.
3. Safe by default: passive unless the user confirms they may test the target.
4. Everything stays on the user's machine.
5. Plain language first, full technical detail one step away.

## Accessibility & Inclusion

No product-specific requirement was set. Default to WCAG 2.2 AA; severity must never be conveyed by color alone.
