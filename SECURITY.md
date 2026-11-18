# Security policy

## Report a vulnerability

Use GitHub's private reporting: open the **Security** tab of this repository, choose **Report a vulnerability**, and describe the problem. Please do not open a public issue for a security bug.

Include what you did, what you expected, what happened, and the version (shown on the Settings screen, or the installer's file name). A report is read on a best-effort basis: this is a one-person project, so there is no fixed response time.

## Which versions get fixes

Only the latest release. Download the newest installer from the Releases page.

## What counts

- A way for a web page, a scanned target, or a scanned repository to make the app run code, read files or send data it should not. Scanned content is untrusted input.
- A way around the consent gate: an active scan that starts without the user's confirmation, or against a host outside the allowed scope.
- A flaw in how the app downloads, verifies or removes tools (wrong checksum accepted, a path outside the app folder deleted).
- A leak of the local API token, or a request that is accepted without it.

## What does not count

- Findings that the bundled scanners report about a target. Report those to the scanner's own project.
- Vulnerabilities in a third-party tool the app installs. Report those upstream; the installer only downloads them from their publishers.
- Problems that need an attacker who already controls your user account or the folder the app is installed in.
- The Windows "unknown publisher" or SmartScreen warning. The installer is not code-signed yet.

## Using the app safely

Security Agent runs active tests against web apps and servers. Only scan systems you own or have written permission to test. Scanning someone else's system without permission can be illegal. The app asks you to confirm authorization before an active scan, and everything it does runs on your computer: no scan data is uploaded.
