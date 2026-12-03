"""
Writes the installer's component list from tools/registry.py, so the winget/pip ids live in one place.

    python packaging/gen_installer_components.py

Creates packaging/components.iss ([Components] lines) and packaging/components_code.pas (Pascal, included in
installer.iss). Both are generated: do not edit them, they are git-ignored.
Offered: every scan tool with a winget or pip package, grouped by scan type, each with license, size and an ACTIVE note.
Java, Python, Git, WebView2 and winget are prerequisites (installer.iss Ensure*), not components.
"""

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from tools.adapters import ADAPTERS  # noqa: E402
from tools.registry import (BY_NAME, GIT_WINGET, JAVA_TITLE, JAVA_WINGET, NPCAP, PYLAUNCHER_WINGET, PYTHON_MAX, PYTHON_MIN,  # noqa: E402
                            PYTHON_USER_OVERRIDE, PYTHON_WINGET, TEMURIN_WINGET, TOOLS, WEBVIEW2_WINGET, winget_args)

# shortcut: rough installed sizes in MB; measure a real install and update.
SIZE_MB = {"semgrep": 300, "trivy": 200, "gitleaks": 25, "pip-audit": 60, "nmap": 100, "zap": 250, "npm": 90,
           "sqlmap": 15, "bandit": 45, "syft": 60, "grype": 100, "sslyze": 50, "ffuf": 15, "feroxbuster": 15, "checkov": 250, "hadolint": 10, "zizmor": 15,
           "guarddog": 350, "schemathesis": 90, "skillspector": 150,
           "wafw00f": 25, "checkdmarc": 40, "shellcheck": 15, "mcp-scanner": 180}      # GuardDog installs Semgrep too (about 300 MB)
DEFAULT_SIZE_MB = 50
JAVA_SIZE_MB = 320   # counted on the app line: Java is a prerequisite, installed only when no Java 17+ is found
PYTHON_SIZE_MB = 110  # same for Python (installed only when no Python 3.10+ is registered)
GIT_SIZE_MB = 300     # same for Git; WebView2 (about 250 MB) is left out: nearly every PC already has it


def q(s: str) -> str:
    return s.replace("'", "''")


# Components page groups, in this order (ToolSpec.phase -> title)
GROUPS = {"dast": "Web application testing", "sast": "Source code analysis", "dependency": "Dependencies and SBOM",
          "network": "Network and TLS"}


def ticked(t) -> bool:
    """On in the Full install: every scan tool the default profiles use. Left off: opt-in tools (SQLMap) and tools that
    are not part of a scan (Syft only exports an SBOM); the user can still tick them."""
    opt_in = t.name in ADAPTERS and not ADAPTERS[t.name].default_on
    return t.wired and not opt_in


def entries():
    """(component path, steps, tool) per offered tool: every scan tool that has a winget or pip package.
    Tools that are only a download (nuclei, httpx, dalfox, trufflehog) have no installer command yet (plan 10.4)."""
    out = []
    # installer.iss makes {app}\pytools\<pip id>\Scripts\<id>.exe and asks `--check-tool <pip id>`: one name for all three
    assert all(t.pip == t.name == t.exe for t in TOOLS if t.pip), [t.name for t in TOOLS if t.pip and not t.pip == t.name == t.exe]
    for t in TOOLS:
        if not (t.winget or t.pip) or t.phase not in GROUPS:
            continue
        if t.pip_pin:       # the wizard's pip step takes a bare package name; a pinned tool is installed from the app's Setup or Tools screen
            continue
        comp = f"grp_{t.phase}\\tool_" + t.name.replace("-", "_")     # Inno shows a backslash as a child of its group
        if t.winget:
            # npm: look for the program, not the winget package: Node from nvm or the nodejs.org installer must not be installed twice
            check = "where npm >nul 2>&1" if t.name == "npm" else f"winget list --id {t.winget} --exact --accept-source-agreements --disable-interactivity >nul 2>&1"   # on a clean PC the first winget call asks to accept the source terms and, with output hidden, waits for ever
            steps = [(t.title, "winget", t.winget, check, " ".join(winget_args(t.winget) + ["--silent"]))]
        else:
            # no check command: installer.iss runs pip with the python.exe it found (PATH is stale after installing
            # Python); the install text is only shown to the user as the command to run by hand
            steps = [(t.title, "pip", t.pip, "", f"python -m pip install --user {t.pip}")]
        out.append((comp, steps, t))
    return out


def describe(t) -> str:
    """Page text: what it is, whether it sends attack traffic, its license and size, so nothing is hidden."""
    lic = t.license.split(" (")[0] or "see its site"
    size = SIZE_MB.get(t.name, DEFAULT_SIZE_MB)
    active = " - ACTIVE: sends attack traffic, scan only what you own" if t.active else ""
    return f"{t.title} - {t.purpose}{active} ({lic}, about {size} MB)"


def main() -> None:
    items = entries()
    lines = ['Name: "app"; Description: "ScanSeal (required; installs Java, Python, Git and WebView2 if missing)"; '
             f'ExtraDiskSpaceRequired: {(JAVA_SIZE_MB + PYTHON_SIZE_MB + GIT_SIZE_MB) * 1024 * 1024}; Types: full compact custom; Flags: fixed']
    for phase, title in GROUPS.items():
        if any(t.phase == phase for _c, _s, t in items):
            lines.append(f'Name: "grp_{phase}"; Description: "{title}"; Types: full')
            for comp, _steps, t in (i for i in items if i[2].phase == phase):
                types = "full" if ticked(t) else "custom"
                lines.append(f'Name: "{comp}"; Description: "{describe(t)}"; '
                             f'ExtraDiskSpaceRequired: {SIZE_MB.get(t.name, DEFAULT_SIZE_MB) * 1024 * 1024}; Types: {types}')
    (HERE / "components.iss").write_text("\n".join(lines) + "\n", encoding="ascii")

    py_install = " ".join(winget_args(PYTHON_WINGET) + ["--scope", "user", "--silent", "--override", f'"{PYTHON_USER_OVERRIDE}"'])
    # Java is a prerequisite, not a component: installer.iss EnsureJava runs this when the app finds no Java 17+
    code = ["const", f"  JAVA_PKG = '{JAVA_WINGET}';", f"  JAVA_TITLE = '{q(JAVA_TITLE)}';", f"  NODE_PKG = '{BY_NAME['npm'].winget}';", f"  JAVA_INSTALL = '{q(' '.join(winget_args(JAVA_WINGET) + ['--silent']))}';",
            f"  PY_PKG = '{PYTHON_WINGET}';", f"  PY_MIN_MINOR = {PYTHON_MIN[1]};", f"  PY_MAX_MINOR = {PYTHON_MAX[1]};",
            f"  PY_INSTALL = '{q(py_install)}';",
            f"  GIT_PKG = '{GIT_WINGET}';", f"  GIT_INSTALL = '{q(' '.join(winget_args(GIT_WINGET) + ['--silent']))}';",
            f"  WV2_PKG = '{WEBVIEW2_WINGET}';", f"  WV2_INSTALL = '{q(' '.join(winget_args(WEBVIEW2_WINGET) + ['--silent']))}';",
            # plan 10.11: packages that come with another install, and the ones only an elevated helper can remove
            f"  TEMURIN_PKG = '{TEMURIN_WINGET}';", f"  PYLAUNCHER_PKG = '{PYLAUNCHER_WINGET}';", f"  NPCAP_PKG = '{NPCAP}';",
            f"  NMAP_PKG = '{BY_NAME['nmap'].winget}';", f"  ZAP_PKG = '{BY_NAME['zap'].winget}';", "",
            "procedure RegisterTools;", "begin"]
    for comp, steps, _t in items:
        for label, kind, pkg, check, install in steps:
            code.append(f"  AddTool('{q(comp)}', '{q(label)}', '{kind}', '{q(pkg)}', '{q(check)}', '{q(install)}');")
    code += ["end;", ""]
    (HERE / "components_code.pas").write_text("\n".join(code), encoding="ascii")
    print(f"{len(items)} optional tools written to {HERE}")


if __name__ == "__main__":
    main()
