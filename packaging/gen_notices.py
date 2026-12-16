"""
Writes THIRD_PARTY_NOTICES.md (plan 10.5): what the installer ships, with each license text, and what it only downloads.

Run after PyInstaller, from the build venv (packaging\\build.bat does): the Python package list is read from the packages
the app bundles, which only that venv has. Texts come from each package's dist-info and node_modules, never typed by hand.
"""
import importlib.metadata as md
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tools.registry import GIT_WINGET, JAVA_WINGET, PYTHON_WINGET, TOOLS, WEBVIEW2_WINGET  # noqa: E402

RUNTIME = ["requests", "fastapi", "pywebview", "uvicorn", "websockets"]     # requirements.txt: what the app imports
BUNDLED_EXTRA = ["setuptools"]      # PyInstaller keeps its dist-info in the bundle: listed, though only metadata
LICENSE_FILES = re.compile(r"^(LICENSE|LICENCE|COPYING|NOTICE)", re.I)

# Homepages: winget show (winget ids) and PyPI project_urls (pip ids), read 2026-11-14. Licenses come from the registry.
HOME = {
    "semgrep": "https://semgrep.dev", "trivy": "https://aquasecurity.github.io/trivy", "gitleaks": "https://github.com/gitleaks/gitleaks",
    "pip-audit": "https://github.com/pypa/pip-audit", "npm": "https://nodejs.org", "nmap": "https://nmap.org",
    "zap": "https://github.com/zaproxy/zaproxy", "sqlmap": "https://sqlmap.org", "bandit": "https://bandit.readthedocs.io/",
    "syft": "https://github.com/anchore/syft", "grype": "https://github.com/anchore/grype", "sslyze": "https://github.com/nabla-c0d3/sslyze",
    "ffuf": "https://github.com/ffuf/ffuf", "feroxbuster": "https://github.com/epi052/feroxbuster",
    "checkov": "https://github.com/bridgecrewio/checkov", "hadolint": "https://github.com/hadolint/hadolint",
    "zizmor": "https://github.com/zizmorcore/zizmor", "guarddog": "https://github.com/DataDog/guarddog",
    "schemathesis": "https://github.com/schemathesis/schemathesis", "skillspector": "https://github.com/NVIDIA/SkillSpector",
    "wafw00f": "https://github.com/EnableSecurity/wafw00f", "checkdmarc": "https://github.com/domainaware/checkdmarc",
    "shellcheck": "https://www.shellcheck.net/", "mcp-scanner": "https://github.com/cisco-ai-defense/mcp-scanner",
}
PREREQS = [   # installed by the installer with winget when missing; never copied into the installer
    ("Microsoft OpenJDK 21", JAVA_WINGET, "GPL-2.0 with Classpath Exception", "https://www.microsoft.com/openjdk", "ZAP needs Java"),
    ("Python 3.13", PYTHON_WINGET, "PSF-2.0", "https://www.python.org/", "runs the pip tools"),
    ("Git", GIT_WINGET, "GPL-2.0", "https://gitforwindows.org/", "Gitleaks reads the git history through it"),
    ("Node.js (with npm)", "OpenJS.NodeJS", "MIT (npm: Artistic-2.0)", "https://nodejs.org/", "npm audit"),
    ("Microsoft Edge WebView2 Runtime", WEBVIEW2_WINGET, "Proprietary (Microsoft's own terms, free to use)",
     "https://developer.microsoft.com/microsoft-edge/webview2/", "shows the app window"),
]
DOWNLOAD_ONLY = ("nuclei", "httpx", "trufflehog", "dalfox", "osv-scanner", "katana")     # in the registry with a download page, no installer step yet


def texts(files):
    out = []
    for f in files:
        try:
            out.append(f.read_text(encoding="utf-8", errors="replace").strip())
        except OSError:
            pass
    return "\n\n".join(out) or "(no license file in the package: see the project page)"


def closure(names):
    seen, todo = {}, list(names)
    while todo:
        n = todo.pop()
        key = re.sub(r"[-_.]+", "-", n).lower()
        if key in seen:
            continue
        try:
            d = md.distribution(n)
        except md.PackageNotFoundError:
            continue    # an optional or platform extra that is not installed
        seen[key] = d
        for r in d.requires or []:
            m = re.match(r"[A-Za-z0-9_.-]+", r)
            if m and "extra ==" not in r and ("sys_platform" not in r or "win32" in r):
                todo.append(m.group())
    return [seen[k] for k in sorted(seen)]


def pkg_license(d):
    m = d.metadata
    lic = (m.get("License-Expression") or "").strip()
    if not lic:
        lic = "; ".join(c.split("::")[-1].strip() for c in m.get_all("Classifier") or [] if c.startswith("License ::"))
    raw = (m.get("License") or "").strip()
    return lic or (raw.splitlines()[0][:60] if raw else "see its license file")


def dist_texts(d):
    files = [Path(str(d.locate_file(f))) for f in d.files or [] if LICENSE_FILES.match(Path(str(f)).name) and ".dist-info" in str(f)]
    return texts(sorted(files))


def python_section():
    rows, blocks = [], []
    for d in closure(RUNTIME + BUNDLED_EXTRA):
        n, v = d.metadata["Name"], d.version
        home = d.metadata.get("Home-page") or next((u.split(",", 1)[1].strip() for u in d.metadata.get_all("Project-URL") or []), "")
        rows.append(f"| {n} {v} | {pkg_license(d)} | {home} |")
        blocks.append(f"#### {n} {v}\n\n```text\n{dist_texts(d)}\n```\n")
    return rows, blocks


def npm_section():
    lock = json.loads((ROOT / "ui" / "package-lock.json").read_text(encoding="utf-8"))
    rows, blocks = [], []
    for key, p in sorted(lock["packages"].items()):
        if not key or p.get("dev") or "node_modules/" not in key:
            continue
        name = key.split("node_modules/")[-1]
        if name.startswith("@types/") or name == "csstype":
            continue    # type declarations: erased by the build, nothing of them ships
        folder = ROOT / "ui" / key
        files = sorted(f for f in folder.glob("*") if f.is_file() and LICENSE_FILES.match(f.name)) if folder.is_dir() else []
        rows.append(f"| {name} {p['version']} | {p.get('license', '?')} | https://www.npmjs.com/package/{name} |")
        blocks.append(f"#### {name} {p['version']}\n\n```text\n{texts(files)}\n```\n")
    return rows, blocks


def main():
    py_rows, py_blocks = python_section()
    js_rows, js_blocks = npm_section()
    L = ["# Third-party notices", "",
         "ScanSeal itself is MIT-licensed (see `LICENSE`). This file lists what is in the installer, with each license text, and",
         "the programs the installer only **downloads and runs as separate programs**. Generated by `packaging/gen_notices.py`.", "",
         "## 1. Shipped inside the installer", "",
         "| Component | License | Source |", "|---|---|---|"]
    L += py_rows + js_rows
    L += ["| Python 3.11 runtime (`python311.dll`) | PSF-2.0 | https://www.python.org/ |",
          "| OpenSSL 3 (`libssl-3.dll`, `libcrypto-3.dll`) | Apache-2.0 | https://www.openssl.org/ |",
          "| libffi (`libffi-8.dll`) | MIT | https://sourceware.org/libffi/ |",
          "| SQLite (`sqlite3.dll`) | Public domain | https://www.sqlite.org/ |",
          "| Microsoft Visual C++ runtime (`VCRUNTIME140.dll`) | Microsoft redistributable terms | https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files |",
          "| PyInstaller bootloader (the `.exe` stub) | GPL-2.0 with the PyInstaller exception: a program built with it may use any license | https://pyinstaller.org/en/stable/license.html |",
          "| pythonnet `Python.Runtime.dll`, clr_loader | MIT | https://github.com/pythonnet/pythonnet |",
          "| Microsoft.Web.WebView2 .NET wrapper (`webview\\lib\\*.dll`) | Microsoft's license file in the NuGet package (not copied here) | https://www.nuget.org/packages/Microsoft.Web.WebView2 |",
          "", "Fonts: Public Sans and JetBrains Mono (OFL-1.1), listed in the npm table with their license text below.", "",
          "### License texts: Python packages", ""] + py_blocks
    L += ["### License texts: web interface (npm)", ""] + js_blocks
    L += ["## 2. Downloaded by the installer or the app, never shipped", "",
          "Each is fetched from its publisher with winget or pip and runs as its own program. ScanSeal does not copy, link or",
          "modify them, so their licenses do not apply to ScanSeal's code. Their terms apply to **you**, the user.", "",
          "| Tool | License | Installed with | Homepage |", "|---|---|---|---|"]
    for t in TOOLS:
        if t.winget or t.pip:
            L.append(f"| {t.title} | {t.license} | {'winget ' + t.winget if t.winget else 'pip ' + t.pip_arg} | {HOME[t.name]} |")
    dl = [t for t in TOOLS if t.name in DOWNLOAD_ONLY]
    L += ["", "Not installed by the installer yet (download page only): " + "; ".join(f"{t.title} ({t.license}) {t.url}" for t in dl) + ".", "",
          "### Prerequisites the installer adds when missing", "", "| Program | License | winget id | Homepage | Used for |", "|---|---|---|---|---|"]
    L += [f"| {a} | {c} | {b} | {d} | {e} |" for a, b, c, d, e in PREREQS]
    L += ["", "### Terms to know", "",
          "- **Nmap** is under the Nmap Public Source License (NPSL), based on GPLv2 with extra terms. It is free to use; the NPSL forbids",
          "  redistributing Nmap inside proprietary products (the maker sells an OEM license for that). ScanSeal does not redistribute it.",
          "- **Semgrep** (engine, LGPL-2.1) is run with ScanSeal's own rule file. Registry rules are downloaded only if you add them with `SEMGREP_RULES`; they are under the",
          "  Semgrep Rules License v1.0: *\"You may use the rules only for your own internal business purposes\"*, and they may not be distributed",
          "  or offered to others as a service. Using them on your own code is fine; do not host them as a scanning service or copy them.",
          "  Full text: https://semgrep.dev/legal/rules-license",
          "- **sslyze** and **TruffleHog** are AGPL-3.0; **SQLMap**, **Hadolint**, **ShellCheck** and **Git** are GPL. They run as separate programs and are not part of ScanSeal.",
          "- **Active scanners** (ZAP, Nmap, SQLMap, ffuf, feroxbuster, Nuclei, Dalfox) send attack traffic. Use them only on systems you own or may test.",
          "- **WebView2 Runtime** is Microsoft software under Microsoft's own terms, not open source. Without it the app window cannot open.", ""]
    (ROOT / "THIRD_PARTY_NOTICES.md").write_text("\n".join(L), encoding="utf-8", newline="\n")
    print(f"notices written: {len(py_rows)} python, {len(js_rows)} npm packages")


if __name__ == "__main__":
    main()
