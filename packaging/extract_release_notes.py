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
        "## Install (Windows 10 / 11)\n\n"
        "1. Download **`ScanSeal-Setup.exe`** and **`SHA256SUMS.txt`** below.\n"
        "2. Optional: check the download is genuine. The two values printed by these commands must match:\n\n"
        "```powershell\n"
        "Get-FileHash .\\ScanSeal-Setup.exe -Algorithm SHA256\n"
        "Get-Content .\\SHA256SUMS.txt\n"
        "```\n\n"
        "3. Run the installer. **Already have ScanSeal?** Install over it: your scans and settings are kept.\n\n"
        "New to ScanSeal? Follow [Get started in 5 minutes](https://github.com/mirceas94/ScanSeal#get-started-in-5-minutes).\n\n"
        "## Good to know\n\n"
        "- The installer is **not code-signed** yet. If Windows shows \"Windows protected your PC\", choose **More info**, then **Run anyway**.\n"
        "- The scanners are not bundled. The installer downloads the ones you choose directly from their publishers.\n"
        "- Only scan systems you own or have written permission to test.\n"
        "- ScanSeal never updates itself in the background: use **Settings → About & updates → Check for app updates**, or download newer installers from the Releases page.\n\n"
        "More: [README](https://github.com/mirceas94/ScanSeal#readme) · "
        "[What leaves your computer](https://github.com/mirceas94/ScanSeal#what-leaves-your-computer-and-when) · "
        "[Troubleshooting](https://github.com/mirceas94/ScanSeal#troubleshooting) · "
        "[Third-party licenses](https://github.com/mirceas94/ScanSeal/blob/main/THIRD_PARTY_NOTICES.md)\n"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(body + footer, encoding="utf-8")
    print(f"Wrote release notes for {version} to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
