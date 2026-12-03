"""Extract the matching version section from CHANGELOG.md into a release notes file for GitHub Releases."""
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def extract(version: str, changelog_text: str) -> str:
    ver = version[1:] if version.startswith("v") else version
    pattern = re.compile(rf"^## \[{re.escape(ver)}\][^\n]*\n(.*?)(?=^## \[|^\[[^\]]+\]:|\Z)", re.MULTILINE | re.DOTALL)
    m = pattern.search(changelog_text)
    return m.group(1).strip() if m else ""


def main() -> int:
    if len(sys.argv) < 2:
        raise SystemExit("Usage: python packaging/extract_release_notes.py <output_path> [version]")
    out = Path(sys.argv[1])
    version = sys.argv[2] if len(sys.argv) > 2 else os.environ.get("REF_NAME", "")
    changelog = ROOT / "CHANGELOG.md"
    body = extract(version, changelog.read_text(encoding="utf-8")) if changelog.is_file() and version else ""
    if not body:
        return 0
    footer = (
        "\n\n---\n\n"
        "## Install & Verify (Windows 10 / 11)\n\n"
        "Download **`ScanSeal-Setup.exe`** below. Verify its SHA-256 checksum in PowerShell:\n\n"
        "```powershell\n"
        "Get-FileHash .\\ScanSeal-Setup.exe -Algorithm SHA256\n"
        "Get-Content .\\SHA256SUMS.txt\n"
        "```\n\n"
        "## Good to know\n\n"
        "- The installer is **not code-signed**. Windows SmartScreen may show \"Windows protected your PC\": choose **More info**, then **Run anyway**.\n"
        "- The scanners are not bundled. The installer downloads the ones you choose directly from their publishers.\n"
        "- Only scan systems you own or have written permission to test.\n"
        "- Windows 10 / 11 only for now. No automatic background update check: use **Settings → Check for app updates** or download newer installers from this page.\n\n"
        "Full details, tool list, and privacy ledger: see the [README](https://github.com/mirceas94/ScanSeal#readme). "
        "Third-party licenses: [`THIRD_PARTY_NOTICES.md`](https://github.com/mirceas94/ScanSeal/blob/main/THIRD_PARTY_NOTICES.md).\n"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body + footer, encoding="utf-8")
    print(f"Wrote release notes for {version} to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
