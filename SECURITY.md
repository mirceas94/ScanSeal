# Security policy

ScanSeal is a security tool, so its own security matters. Thank you for helping keep it and its users safe.

## Report a vulnerability

**Please do not open a public issue for a security problem.**

1. Open the **[Security](https://github.com/mirceas94/ScanSeal/security)** tab of this repository.
2. Click **Report a vulnerability**.
3. Describe:
   - what you did (steps to reproduce),
   - what you expected to happen,
   - what actually happened,
   - the ScanSeal version (shown in **Settings → About & updates**, from `scanseal-cli.exe --version`, or in the installer's file name).

Only you and the maintainer can see the report.

### What happens next

This is a one-person project, so there is no fixed response time. You can expect:

- an acknowledgement once the report has been read,
- a fix in a new release if the problem is confirmed,
- credit in the [CHANGELOG](CHANGELOG.md) if you want it.

Please allow a reasonable time for a fix to be released before you disclose the problem publicly.

## Supported versions

| Version | Gets security fixes |
|---|---|
| Latest release | Yes |
| Any older release | No. Update to the [latest release](https://github.com/mirceas94/ScanSeal/releases/latest). |

## What counts as a vulnerability

- A web page, scanned target, or scanned repository (including its `.scanseal.toml`) that makes the app run code, read files, or send data it should not. Everything ScanSeal scans is treated as untrusted input.
- A way around the consent gate: an active scan (desktop or CLI) that starts without the user's confirmation, or that reaches a host outside the allowed scope.
- A flaw in how the app downloads, verifies, or removes tools, for example a wrong checksum being accepted, or a path outside the app's folders being deleted.
- A leak of the local API token or scan auth credentials (in logs, history, events, or exported reports), or a request to the local API that is accepted without the token.

## What does not count

- **Findings about a scanned target.** Those are the scanners doing their job. Report a wrong result to the scanner's own project.
- **Vulnerabilities in a third-party scanner** that ScanSeal installs. Report those to that project. ScanSeal only downloads it from its publisher.
- **Attacks that need control of your user account**, or of the folder ScanSeal is installed in, to begin with.
- **The Windows "unknown publisher" or SmartScreen warning.** The installer is not code-signed yet. You can check the download against `SHA256SUMS.txt` on the release page.

## Using ScanSeal safely

ScanSeal can run active tests against web applications and servers. **Only scan systems you own or have written permission to test.** Scanning someone else's system without permission can be illegal.

The app asks you to confirm authorization before every active scan. Everything it does runs on your computer, and no scan data is uploaded. The [README](README.md#what-leaves-your-computer-and-when) lists every network connection the app can make.
