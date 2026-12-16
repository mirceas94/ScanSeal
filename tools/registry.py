"""
Tool registry and health check
==============================

Describes every external tool the app uses or plans to use, and detects which ones
are installed (path + version). Tools are never bundled (licenses): when one is
missing the UI shows `install_hint()` and, for winget/pip tools, can run it.

winget IDs below were verified with `winget show --id <id> --exact`; tools without
a verified package list a download URL only.
"""

import glob
import os
import re
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, asdict
from typing import Dict, List, NamedTuple, Optional, Tuple

from tools import binpath as _binpath
from tools.binpath import bin_exe, candidates, launch, pytools_exe, refresh_path, venv_broken, which

def _default_zap_dir() -> str:
    if os.name == "nt":
        return r"C:\Program Files\ZAP\Zed Attack Proxy"
    # Linux package / tarball locations; the first that exists wins, else the usual one
    dirs = ["/usr/share/zaproxy", "/opt/zaproxy", "/opt/ZAP", os.path.expanduser("~/ZAP")]
    return next((d for d in dirs if os.path.isdir(d)), dirs[0])


ZAP_DEFAULT_DIR = os.environ.get("ZAP_HOME") or _default_zap_dir()
ZAP_LAUNCHER = "zap.bat" if os.name == "nt" else "zap.sh"


@dataclass(frozen=True)
class ToolSpec:
    name: str               # registry key, also the binary name unless `binary` is set
    title: str
    purpose: str
    phase: str              # network | sast | dependency | dast
    tier: str               # core | A | B
    wired: bool             # already used by a scanner
    active: bool = False    # sends attack traffic: needs the authorization gate
    binary: str = ""
    version_args: tuple = ("--version",)
    winget: str = ""
    pip: str = ""
    pip_pin: str = ""       # what pip is given when the newest release cannot be installed (GuardDog 3.x needs a Rust-built wheel Windows lacks)
    py_min: tuple = ()      # a pip tool that needs a newer Python than PYTHON_MIN, e.g. (3, 12)
    url: str = ""
    license: str = ""
    ident: str = ""         # text the version output must contain (rejects same-named other tools)

    @property
    def exe(self) -> str:
        return self.binary or self.name

    @property
    def pip_arg(self) -> str:
        """The requirement given to `pip install`: the pin when there is one, else the package name."""
        return self.pip_pin or self.pip


TOOLS: List[ToolSpec] = [
    # --- core, wired --------------------------------------------------------
    ToolSpec("semgrep", "Semgrep", "Static code analysis", "sast", "core", True, pip="semgrep", license="LGPL-2.1 (registry rules: non-commercial)"),
    ToolSpec("trivy", "Trivy", "Dependency CVEs and secrets", "dependency", "core", True, winget="AquaSecurity.Trivy", license="Apache-2.0"),
    ToolSpec("gitleaks", "Gitleaks", "Secrets in git history", "sast", "core", True, version_args=("version",), winget="Gitleaks.Gitleaks", license="MIT"),
    ToolSpec("pip-audit", "pip-audit", "Python dependency audit", "dependency", "core", True, pip="pip-audit", license="Apache-2.0"),
    ToolSpec("npm", "npm audit", "Node dependency audit", "dependency", "core", True, winget="OpenJS.NodeJS", license="Artistic-2.0"),
    ToolSpec("nmap", "Nmap", "Port and service scan", "network", "core", True, active=True, winget="Insecure.Nmap", license="NPSL (do not bundle)"),
    ToolSpec("zap", "OWASP ZAP", "Web spider, passive and active scan", "dast", "core", True, active=True, binary=ZAP_LAUNCHER, version_args=(), winget="ZAP.ZAP", license="Apache-2.0"),
    # --- installed but not wired yet ---------------------------------------
    ToolSpec("sqlmap", "SQLMap", "SQL injection testing", "dast", "B", True, active=True, pip="sqlmap", license="GPL-2.0"),
    # --- Tier A -------------------------------------------------------------
    ToolSpec("nuclei", "Nuclei", "Template-based CVE and misconfiguration scan", "dast", "A", True, active=True, version_args=("-version",), url="https://github.com/projectdiscovery/nuclei/releases", license="MIT"),
    ToolSpec("bandit", "Bandit", "Python static analysis", "sast", "A", True, pip="bandit", license="Apache-2.0"),
    ToolSpec("syft", "Syft", "SBOM generation", "dependency", "A", False, version_args=("version",), winget="Anchore.Syft", license="Apache-2.0"),
    ToolSpec("grype", "Grype", "SBOM vulnerability matching", "dependency", "A", True, version_args=("version",), winget="Anchore.Grype", license="Apache-2.0"),
    ToolSpec("sslyze", "sslyze", "TLS and certificate weaknesses", "network", "A", True, pip="sslyze", license="AGPL-3.0 (do not bundle)"),
    ToolSpec("ffuf", "ffuf", "Content discovery", "dast", "A", True, active=True, version_args=("-V",), winget="ffuf.ffuf", license="MIT"),
    ToolSpec("feroxbuster", "feroxbuster", "Recursive content discovery", "dast", "A", True, active=True, winget="epi052.feroxbuster", license="MIT"),
    ToolSpec("httpx", "httpx", "Technology fingerprinting", "network", "A", True, version_args=("-version",), url="https://github.com/projectdiscovery/httpx/releases", license="MIT", ident="projectdiscovery"),  # the Python httpx package also installs an httpx command
    # --- Tier B -------------------------------------------------------------
    ToolSpec("checkov", "Checkov", "IaC security checks", "sast", "B", True, version_args=("--version",), pip="checkov", license="Apache-2.0"),
    ToolSpec("hadolint", "Hadolint", "Dockerfile linting", "sast", "B", True, winget="hadolint.hadolint", license="GPL-3.0"),
    ToolSpec("zizmor", "zizmor", "GitHub Actions workflow audit", "sast", "B", True, pip="zizmor", license="MIT"),
    ToolSpec("trufflehog", "TruffleHog", "Verified secret detection", "sast", "B", True, url="https://github.com/trufflesecurity/trufflehog/releases", license="AGPL-3.0 (do not bundle)"),
    ToolSpec("dalfox", "Dalfox", "XSS scanner", "dast", "B", True, active=True, url="https://github.com/hahwul/dalfox/releases", license="MIT"),
    ToolSpec("katana", "Katana", "Crawler: finds pages and parameters on the target host for Dalfox, SQLMap and Nuclei", "dast", "B", True, active=True,
             version_args=("-version",), url="https://github.com/projectdiscovery/katana/releases", license="MIT", ident="projectdiscovery"),
    ToolSpec("osv-scanner", "OSV-Scanner", "Lockfile CVEs and malicious packages from osv.dev. Sends package names and versions to osv.dev (no source code); off unless switched on",
             "dependency", "B", True, url="https://github.com/google/osv-scanner/releases", license="Apache-2.0"),
    ToolSpec("guarddog", "GuardDog", "Suspicious npm and PyPI packages (install scripts, data theft, obfuscation). Downloads every package listed in requirements.txt or package.json "
             "from pypi.org or npmjs.org and asks github.com to compare it with its repository; off unless switched on", "dependency", "B", True,
             pip="guarddog", pip_pin="guarddog==2.10.0", license="Apache-2.0"),
    ToolSpec("schemathesis", "Schemathesis", "API fuzzing from the OpenAPI definition given to the scan. Sends many generated requests to the target (read-only methods unless "
             "the Deep profile); off unless switched on", "dast", "B", True, active=True, pip="schemathesis", license="MIT"),
    # installed from the PyPI wheel by direct URL, checked by SHA-256 (pip refuses a different file). A new version means a new pin here.
    # Not the GitHub source archive: Windows Defender flags and removes it mid-install (pip Errno 22).
    ToolSpec("skillspector", "SkillSpector", "AI agent skills and MCP servers: prompt injection, data theft, supply-chain tricks. Static checks only (no AI model, no API key, "
             "no OSV.dev lookup); only runs when a folder holds a SKILL.md; needs Python 3.12 or newer; off unless switched on", "sast", "B", True,
             pip="skillspector", py_min=(3, 12), license="Apache-2.0",
             pip_pin="skillspector @ https://files.pythonhosted.org/packages/bd/ef/5d3e1d3c0b7c8c4081eb0e350456cc88b3c15b56a51700825037f40e58a1/skillspector-2.13.8-py3-none-any.whl"
                     "#sha256=ad3e91a23830434d798cba46d3cf7b431990f64e6b7397939713305e55da1332"),
    ToolSpec("wafw00f", "WAFW00F", "Web Application Firewall fingerprinting (warns when a WAF may filter active DAST probes)",
             "network", "A", True, active=True, pip="wafw00f", license="BSD-3-Clause"),
    ToolSpec("checkdmarc", "checkdmarc", "Passive DNS audit of SPF, DMARC, MTA-STS, and DNSSEC email security records (skips localhost and raw IPs)",
             "network", "A", True, pip="checkdmarc", license="Apache-2.0"),
    ToolSpec("shellcheck", "ShellCheck", "Static analysis for shell scripts (.sh, .bash, .ksh, .dash)",
             "sast", "B", True, winget="koalaman.shellcheck", license="GPL-3.0"),
    ToolSpec("mcp-scanner", "MCP Scanner", "Static offline YARA and schema audit of MCP tool, prompt, resource, and config JSON files (Cisco AI Defense). "
             "Never executes MCP servers and never calls an LLM or cloud API; needs Python 3.12 or newer; off unless switched on",
             "sast", "B", True, pip="mcp-scanner", pip_pin="cisco-ai-mcp-scanner", py_min=(3, 12), version_args=(), license="Apache-2.0"),
]
BY_NAME = {t.name: t for t in TOOLS}


class Download(NamedTuple):
    url: str        # one fixed GitHub release file, never a URL from the network or the user
    sha256: str
    size: int       # bytes; a bigger download is stopped
    member: str     # the one file taken out of the archive


# Tools with no winget or pip package (plan 10.10). Pinned by version and SHA-256: the hash is the GitHub asset digest,
# checked against each release's own checksum file (last refresh 2026-12-16). A new version means a new pin here.
DOWNLOADS: Dict[str, Download] = {
    "nuclei": Download("https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip",
                       "bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2", 46067128, "nuclei.exe"),
    "httpx": Download("https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_windows_amd64.zip",
                      "fcc86df0f8d72e98c9e14f2c43f8022f947edf08e90885124b1af04add69605e", 18566774, "httpx.exe"),
    "trufflehog": Download("https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_windows_amd64.tar.gz",
                           "c09bf4660d3d38adb270932bb5cd58ee572867b315cf70dccfe3d217654016ea", 78370088, "trufflehog.exe"),
    "dalfox": Download("https://github.com/hahwul/dalfox/releases/download/v3.3.0/dalfox-v3.3.0-windows-x86_64.zip",
                       "b0f2b260c1f3f1a4bdfe6784c21e0029e073db7be1d9afc64642420603adbff4", 7283237, "dalfox.exe"),
    "katana": Download("https://github.com/projectdiscovery/katana/releases/download/v1.9.0/katana_1.9.0_windows_amd64.zip",
                       "9e74ba15955c6dcff1548d027f0b2bbad9addffba2c6817cc2a237754d6e62bd", 16664976, "katana.exe"),
    "osv-scanner": Download("https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_windows_amd64.exe",
                            "7121dcf420aefbbf89a7f0050c4d3094e079ff93afd334dfc96f16b02ec85800", 59462656, "osv-scanner.exe"),   # a bare exe, no archive
}

_VER = re.compile(r"\d+(?:\.\d+)+(?:[-+.\w]*)?")


JAVA_MIN = 17                       # ZAP 2.17 needs Java 17 or newer
_JAVA_VER = re.compile(r'version "([^"]+)"')
_JAVA: List[Optional[str]] = []     # cached find_java() result; emptied by clear_cache()


def java_major(text: str) -> int:
    """Major version from `java -version` output ("1.8.0_391" -> 8, "21.0.4" -> 21); 0 if unreadable."""
    m = _JAVA_VER.search(text or "")      # not the first line: JAVA_TOOL_OPTIONS adds a "Picked up ..." line
    nums = re.findall(r"\d+", m.group(1)) if m else []
    if not nums:
        return 0
    major = int(nums[0])
    return int(nums[1]) if major == 1 and len(nums) > 1 else major


def _java_candidates() -> List[str]:
    """Every java to try, in order: JAVA_HOME, each PATH entry (an old Java 8 can come first), known install folders."""
    exe = "java.exe" if os.name == "nt" else "java"
    paths = [os.path.join(os.environ["JAVA_HOME"], "bin", exe)] if os.environ.get("JAVA_HOME") else []
    paths += [os.path.join(d, exe) for d in os.environ.get("PATH", "").split(os.pathsep) if os.path.isabs(d)]
    paths += candidates("java")
    out, seen = [], set()
    for p in paths:
        key = os.path.normcase(os.path.abspath(p))
        if key not in seen and os.path.isfile(p):
            seen.add(key)
            out.append(p)
    return out


def find_java() -> Optional[str]:
    """First java that is version 17 or newer (ZAP needs it), or None. Checks every copy, not just the first on PATH."""
    with _CACHE_LOCK:
        if _JAVA:
            return _JAVA[0]
    found = next((p for p in _java_candidates() if java_major(_run(p, ("-version",))) >= JAVA_MIN), None)
    with _CACHE_LOCK:
        _JAVA[:] = [found]
    return found


def _zap_bat() -> Optional[str]:
    p = os.path.join(ZAP_DEFAULT_DIR, ZAP_LAUNCHER)
    return p if os.path.isfile(p) else which(ZAP_LAUNCHER)


def find(spec: ToolSpec) -> Optional[str]:
    """Path of the installed tool, or None. ZAP counts only when Java is there too: it cannot start without it."""
    if spec.name == "zap":
        return _zap_bat() if find_java() else None
    return which(spec.exe)


def _zap_jar_version(path: str) -> str:
    """Read ZAP's installed version from zap-<ver>.jar beside zap.bat/zap.sh without starting the JVM."""
    d = os.path.dirname(path)
    for jar in sorted(glob.glob(os.path.join(d, "zap-*.jar"))):
        stem = os.path.splitext(os.path.basename(jar))[0]
        m = _VER.search(stem)
        if m:
            return m.group().rstrip(".")
    return ""


def _pip_pkg_version(path: str, dist_name: str) -> str:
    """Read an installed Python tool's version from importlib.metadata using the Python that owns `path`."""
    d = os.path.dirname(path)
    py_names = ("python.exe",) if os.name == "nt" else ("python3", "python")
    for folder in (d, os.path.dirname(d)):
        for py_name in py_names:
            py = os.path.join(folder, py_name)
            if os.path.isfile(py):
                out = _run(py, ("-c", "import importlib.metadata as m, sys; print(m.version(sys.argv[1]))", dist_name))
                return out.strip()
    return ""


# Tools that lack a working --version flag: probe via package metadata instead of running --version.
# GuardDog's --version loads every rule file with the Windows code page and crashes, so a good install showed as Missing;
# it also refreshes its popular-package lists from the network, which a plain tool check must not do.
_META_DIST = {"sslyze": "sslyze", "mcp-scanner": "cisco-ai-mcp-scanner", "guarddog": "guarddog"}


def _probe(path: str, spec: ToolSpec) -> str:
    """Raw output of the tool's version command ("" if none or it failed)."""
    if spec.name == "zap":
        return _zap_jar_version(path)
    if spec.name in _META_DIST:
        return _pip_pkg_version(path, _META_DIST[spec.name])
    return _run(path, spec.version_args) if spec.version_args else ""


def _run(path: str, args: tuple) -> str:
    """stdout + stderr of `path args` ("" if it failed or took over 20 s)."""
    try:
        r = subprocess.run([*launch(path), *args], capture_output=True, text=True, timeout=20,
                           stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return (r.stdout or "") + (r.stderr or "")
    except Exception:
        return ""


JAVA_WINGET = "Microsoft.OpenJDK.21"
JAVA_TITLE = "Java 21"                 # the name in installed-tools.txt, written by the installer and the app alike
PYTHON_WINGET = "Python.Python.3.13"   # 3.12 is security-only: python.org no longer ships a newer Windows installer
# Per-user Burn installer flags: skips the machine-wide py launcher so Python 3.13 installs without a UAC admin prompt.
PYTHON_USER_OVERRIDE = "/quiet InstallAllUsers=0 InstallLauncherAllUsers=0 Include_launcher=0 Include_test=0 PrependPath=0"
PYTHON_MIN = (3, 10)                   # semgrep and pip-audit need 3.10 or newer
# A newer Python than the one we install is not used for the pip tools: wheels lag behind (checkov failed on 3.15 for
# want of pycares and pyyaml wheels), so that computer gets 3.13 next to it.
PYTHON_MAX = (3, int(PYTHON_WINGET.rsplit(".", 1)[1]))
PYLAUNCHER_WINGET = "Python.Launcher"  # the Python installer adds the py launcher as its own package; removed with Python
TEMURIN_WINGET = "EclipseAdoptium.Temurin.17.JRE"   # a winget dependency of ZAP.ZAP: installed with ZAP even when Java 21 is there
NPCAP = "Npcap"                        # Nmap's packet driver; no winget package, removed with its own uninstaller
GIT_WINGET = "Git.Git"                 # Gitleaks reads the git history through git
WEBVIEW2_WINGET = "Microsoft.EdgeWebView2Runtime"   # the app window needs it (Windows 11 has it; some Windows 10 do not)


def winget_args(package_id: str) -> List[str]:
    return ["winget", "install", "--id", package_id, "--exact", "--accept-package-agreements", "--accept-source-agreements"]


def install_hint(spec: ToolSpec) -> dict:
    """How to install a missing tool: a shell command the UI can run, or a URL to open.
    winget exists only on Windows; elsewhere a tool is installed with the system's package manager (no command is guessed)."""
    arg = f'"{spec.pip_arg}"' if " " in spec.pip_arg else spec.pip_arg      # a pinned URL requirement has spaces: quote it for a shell
    if spec.winget and os.name == "nt":
        return {"method": "winget", "command": " ".join(winget_args(spec.winget)), "target": spec.name}
    if spec.pip and _binpath.APP_DIR and os.name == "nt":
        # the installed app makes its own venv per tool (backend/installer.py); "python" is the 3.10 to 3.13 it finds
        venv = os.path.join(_binpath.APP_DIR, "pytools", spec.pip)
        return {"method": "pip", "target": spec.name,
                "command": f'python -m venv --clear "{venv}" && "{os.path.join(venv, "Scripts", "python.exe")}" -m pip install --disable-pip-version-check {arg}'}
    if spec.pip:
        return {"method": "pip", "command": f"python -m pip install {arg}"}
    if spec.name in DOWNLOADS and _binpath.APP_DIR and os.name == "nt":
        d = DOWNLOADS[spec.name]
        dest = os.path.join(_binpath.APP_DIR, "bin", spec.name, spec.name + ".exe")
        return {"method": "download", "target": spec.name, "url": spec.url,
                "command": f"Download {d.url} ({d.size / 1e6:.0f} MB), check SHA-256 {d.sha256}, save {d.member} as {dest}"}
    return {"method": "manual", "url": spec.url}


_CACHE: Dict[str, Tuple[Optional[str], str]] = {}
_CACHE_LOCK = threading.Lock()
_GEN = 0    # bumped by clear_cache(): a check that started before it must not store its (possibly stale) answer


_BROKEN_PROBE = (
    "error: uv trampoline",
    "fatal error in launcher",
    "traceback (most recent call last):",
    "modulenotfounderror:",
    "importerror:",
)


def _probe_ok(out: str, spec: ToolSpec) -> bool:
    low = (out or "").lower()
    if any(marker in low for marker in _BROKEN_PROBE):
        return False
    if spec.ident and spec.ident not in low:
        return False
    return True


def _detect(spec: ToolSpec) -> Tuple[Optional[str], str]:
    """(path or None, version output) with identity & broken-launcher checks; cached until clear_cache()."""
    with _CACHE_LOCK:
        if spec.name in _CACHE:
            return _CACHE[spec.name]
        gen = _GEN
    path, out = find(spec), ""
    if path:
        out = _probe(path, spec)
        if not _probe_ok(out, spec):  # broken launcher/shim or different program with same name: try other copies
            path, out = None, ""
            for alt in candidates(spec.exe)[1:]:
                alt_out = _probe(alt, spec)
                if _probe_ok(alt_out, spec):
                    path, out = alt, alt_out
                    break
    with _CACHE_LOCK:
        if gen == _GEN:
            _CACHE[spec.name] = (path, out)
    return path, out


def resolve(spec: ToolSpec) -> Optional[str]:
    """Path to run for this tool, or None. Use this, not find(): it rejects same-named programs."""
    return _detect(spec)[0]


def clear_cache() -> None:
    """Forget detection results (call when tools may have been installed/removed), and pick up PATH changes they made."""
    global _GEN
    refresh_path()
    with _CACHE_LOCK:
        _GEN += 1
        _CACHE.clear()
        _JAVA.clear()


def check_tool(spec: ToolSpec) -> dict:
    path, out = _detect(spec)
    d = {**asdict(spec), "installed": bool(path), "path": path or "", "version": "", "hint": {}}
    d["version_args"] = list(spec.version_args)
    d["venv_broken"] = bool(spec.pip) and not path and venv_broken(spec.exe)   # its venv lost its Python: the installer repairs it
    d["managed"] = bool(path) and bool(spec.pip) and path == pytools_exe(spec.exe)   # in the app's own venv: the app updates it
    # the user's own pip copy: Update installs the app's copy beside it (found first from then on) and never touches theirs
    d["own_copy"] = bool(path) and bool(spec.pip) and not spec.winget and not d["managed"] and bool(_binpath.APP_DIR) and os.name == "nt"
    # the app's own copy (venv or {app}\bin download, or a venv that lost its Python): the Remove button; a copy the user installed is never offered
    d["removable"] = d["managed"] or d["venv_broken"] or (bool(path) and spec.name in DOWNLOADS and path == bin_exe(spec.name))
    if path:
        m = _VER.search(out)
        d["version"] = m.group().rstrip(".") if m else ""
    elif spec.name == "zap" and _zap_bat():     # ZAP is there, Java is not: say so, and offer Java
        d["purpose"] = "ZAP is installed but Java 17 or newer was not found; ZAP cannot run without it"
        d["hint"] = {"method": "winget", "command": " ".join(winget_args(JAVA_WINGET)), "target": "java"} if os.name == "nt" \
            else {"method": "manual", "url": ""}
    else:
        d["hint"] = install_hint(spec)
    return d


def health_check(tier: Optional[str] = None) -> List[dict]:
    """Status of every registered tool (parallel; each version probe has a 20 s cap)."""
    specs = [t for t in TOOLS if tier in (None, t.tier)]
    clear_cache()  # the user may have installed something since the last check
    with ThreadPoolExecutor(max_workers=8) as ex:
        return list(ex.map(check_tool, specs))


if __name__ == "__main__":
    for t in health_check():
        mark = "OK " if t["installed"] else "-- "
        print(f"{mark}{t['name']:12} {t['version']:14} {t['tier']:5} wired={t['wired']!s:5} {t['path'] or t['hint']}")
