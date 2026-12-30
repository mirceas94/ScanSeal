# Contributing to ScanSeal

Thanks for helping. Bug reports, wrong scan results, documentation fixes and code are all welcome.

> [!WARNING]
> Do not open a public issue or pull request for a security problem in ScanSeal, including any way around the consent gate. Follow the [security policy](../SECURITY.md).

Scan only systems you own or have written permission to test, also while developing. Never put real secrets, private targets or unpatched findings in an issue, test or screenshot.

## Ask or report

- **A question or a rough idea:** [Discussions](https://github.com/mirceas94/ScanSeal/discussions).
- **A bug, wrong result, scanner problem or feature:** [open an issue](https://github.com/mirceas94/ScanSeal/issues/new/choose) and pick the matching form.
- **A large change:** open an issue first, so we agree on the approach before you write it.

## Set up

You need Windows, Python 3.11 or newer and Node.js 22 or newer (CI uses Python 3.11 and Node.js 24).

```powershell
python -m pip install -r requirements-dev.txt
npm --prefix ui ci
npm --prefix ui run build
python -m backend.desktop
```

The [README](../README.md#for-developers) covers live reload, building the installer and the project layout.

## Check your change

Run what CI runs:

```powershell
python -m ruff check backend scanners tools packaging tests
python packaging/check_version.py
python -m pytest tests -q

npm --prefix ui run typecheck
npm --prefix ui test
npm --prefix ui run build
```

## Pull requests

- Branch from `main` and keep one topic per pull request.
- Add a test for new behavior and for every bug fix.
- Add user-visible changes under **Unreleased** in [CHANGELOG.md](../CHANGELOG.md).
- Write code, comments, commit messages and titles in English. Commit subjects follow `type: description`, for example `fix:`, `feat:`, `docs:`, `test:` or `chore:`.
- Say in the description what you changed, how you tested it and what you did not check.
- CI and CodeQL must pass, and the maintainer reviews every pull request. This is a one-person project, so a reply can take a while.

## Rules that do not bend

- No active scan starts without the user's confirmation.
- Scan data stays on the user's computer. A new network connection needs a reason and a line in the README.
- Everything scanned is untrusted input, including `.scanseal.toml`.
- A missing or broken tool never looks like a clean result.
- ScanSeal does not bundle third-party scanners.

## Adding a scanner

Open the scanner request form first. A tool needs an open-source license and a clean Windows install. Its entry goes in `tools/registry.py` and its adapter in `tools/adapters/`, with tests.

## New to open source?

[Open Source Guides](https://opensource.guide/how-to-contribute/) explains how contributing works.

By contributing, you agree that your work is licensed under the [MIT License](../LICENSE).
