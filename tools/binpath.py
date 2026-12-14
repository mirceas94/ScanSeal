"""Locate external scanner binaries, including ones installed after this process started."""

import glob
import os
import shutil
import sys
from typing import Optional

# The installed app keeps each pip tool in its own venv, {app}\pytools\<name> (plan 10.7). A dev run has no install folder.
APP_DIR = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else None


def _venv_ok(venv: str) -> bool:
    """A venv runs only while the Python it was made from (`home` in pyvenv.cfg) is still there."""
    try:
        with open(os.path.join(venv, "pyvenv.cfg"), encoding="utf-8") as f:
            home = next((ln.split("=", 1)[1].strip() for ln in f if ln.split("=", 1)[0].strip() == "home"), "")
    except OSError:
        return False
    return bool(home) and os.path.isdir(home)


def venv_broken(name: str) -> bool:
    r"""The installer made {app}\pytools\<name>, but the Python it was made from is gone (plan 10.8)."""
    folder = os.path.join(APP_DIR or "", "pytools", name)
    return bool(APP_DIR) and os.path.isdir(folder) and not _venv_ok(folder)


def pytools_python(name: str) -> Optional[str]:
    """The python.exe of the app's venv for this pip tool (its pip updates the tool), if there is one."""
    if not APP_DIR or not _venv_ok(os.path.join(APP_DIR, "pytools", name)):
        return None
    exe = os.path.join(APP_DIR, "pytools", name, "Scripts" if os.name == "nt" else "bin", "python.exe" if os.name == "nt" else "python")
    return exe if os.path.isfile(exe) else None


def launch(path: str) -> list:
    """argv start for running `path`. pip's .cmd launcher (checkov) runs whatever `python` is first on PATH, which may
    belong to a different Python version and lack the tool's packages: run the script with the Python that owns the
    Scripts folder (venv: Scripts\\python.exe, standard install: ..\\python.exe)."""
    if path.lower().endswith(".cmd"):
        d, script = os.path.dirname(path), path[:-4]
        if os.path.isfile(script):
            for py in (os.path.join(d, "python.exe"), os.path.join(os.path.dirname(d), "python.exe")):
                if os.path.isfile(py):
                    return [py, script]
    return [path]


def pytools_exe(name: str) -> Optional[str]:
    """The app's own copy of a pip tool, if the installer made one."""
    if not APP_DIR:
        return None
    if not _venv_ok(os.path.join(APP_DIR, "pytools", name)):
        return None     # its Python was uninstalled: missing, so the installer makes the venv again
    base = os.path.join(APP_DIR, "pytools", name, "Scripts", name)
    # pip makes name.exe for most tools; checkov ships name.cmd
    return next((p for p in ((base + ".exe", base + ".cmd") if os.name == "nt" else (base,)) if os.path.isfile(p)), None)

def bin_exe(name: str) -> Optional[str]:
    """The app's own download of a tool with no package, {app}\\bin\\<name>\\<name>.exe (plan 10.10), if there is one."""
    p = os.path.join(APP_DIR or "", "bin", name, name + ".exe")
    return p if APP_DIR and os.path.isfile(p) else None


def _py_scripts(exe: str) -> list:
    """pip puts a tool's command in the Python's own Scripts folder, or with --user in %APPDATA%; neither may be on PATH."""
    return [rf"%LOCALAPPDATA%\Programs\Python\Python3*\Scripts\{exe}", rf"%APPDATA%\Python\Python3*\Scripts\{exe}"]


_EXTRA = {
    "semgrep": _py_scripts("semgrep.exe"),
    "bandit": _py_scripts("bandit.exe"),
    "zizmor": _py_scripts("zizmor.exe"),
    "guarddog": _py_scripts("guarddog.exe"),
    "skillspector": _py_scripts("skillspector.exe"),
    "mcp-scanner": _py_scripts("mcp-scanner.exe"),
    "wafw00f": _py_scripts("wafw00f.exe"),
    "checkdmarc": _py_scripts("checkdmarc.exe"),
    "schemathesis": _py_scripts("schemathesis.exe"),
    "sslyze": _py_scripts("sslyze.exe"),
    "git": [r"%ProgramFiles%\Git\cmd\git.exe", r"%LOCALAPPDATA%\Programs\Git\cmd\git.exe"],
    "npm": [r"%ProgramFiles%\nodejs\npm.cmd"],
    "trivy": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\AquaSecurity.Trivy*\trivy.exe"],
    "gitleaks": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\Gitleaks.Gitleaks*\gitleaks.exe"],
    "nmap": [r"C:\Program Files (x86)\Nmap\nmap.exe", r"C:\Program Files\Nmap\nmap.exe"],
    "pip-audit": _py_scripts("pip-audit.exe"),
    "nuclei": [r"%LOCALAPPDATA%\Programs\nuclei\nuclei.exe"],
    "syft": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\Anchore.Syft*\syft.exe"],
    "grype": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\Anchore.Grype*\grype.exe"],
    "ffuf": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\ffuf.ffuf*\ffuf.exe"],
    "feroxbuster": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\epi052.feroxbuster*\feroxbuster.exe"],
    "httpx": [r"%LOCALAPPDATA%\Programs\httpx\httpx.exe"],
    "hadolint": [r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\hadolint.hadolint*\hadolint.exe"],
    "shellcheck": [r"%LOCALAPPDATA%\Microsoft\WinGet\Links\shellcheck.exe",
                   r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\koalaman.shellcheck*\shellcheck*.exe"],
    "checkov": _py_scripts("checkov.exe") + _py_scripts("checkov.cmd"),   # pip gives checkov a .cmd launcher, not an .exe
    "trufflehog": [r"%LOCALAPPDATA%\Programs\trufflehog\trufflehog.exe"],
    "dalfox": [r"%LOCALAPPDATA%\Programs\dalfox\*\dalfox.exe", r"%LOCALAPPDATA%\Programs\dalfox\dalfox.exe"],
    "katana": [r"%LOCALAPPDATA%\Programs\katana\katana.exe"],
    "osv-scanner": [r"%LOCALAPPDATA%\Programs\osv-scanner\osv-scanner.exe"],
    "sqlmap": _py_scripts("sqlmap.exe"),
    # a JDK installed after this process started is not on its PATH yet (Microsoft.OpenJDK.21 lands in Microsoft\jdk-*)
    "java": [r"%ProgramFiles%\Microsoft\jdk-*\bin\java.exe", r"%ProgramFiles%\Eclipse Adoptium\*\bin\java.exe",
             r"%ProgramFiles%\Java\*\bin\java.exe", r"%ProgramFiles%\Zulu\*\bin\java.exe"],
}


# Where a user-level install on Linux/macOS usually lands without being on the PATH of a desktop-launched app.
_POSIX_DIRS = ("~/.local/bin", "~/go/bin", "/usr/local/bin", "/opt/homebrew/bin", "/snap/bin")


def _registry_paths() -> list:
    """Machine then user PATH as stored in the registry, variables expanded (empty off Windows)."""
    if os.name != "nt":
        return []
    import winreg
    out = []
    for hive, sub in ((winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
                      (winreg.HKEY_CURRENT_USER, "Environment")):
        try:
            with winreg.OpenKey(hive, sub) as k:
                out += os.path.expandvars(winreg.QueryValueEx(k, "Path")[0]).split(os.pathsep)
        except OSError:
            pass
    return [p for p in out if p]


def refresh_path(read=_registry_paths) -> None:
    """Append the registry's PATH entries this process does not have yet. A tool installed after the app started (by
    the installer or the Setup screen) is then found, and so is a program it calls, like git for Gitleaks. Never reorders."""
    have = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    seen = {os.path.normcase(p.rstrip("\\/")) for p in have}
    for p in read():
        key = os.path.normcase(p.rstrip("\\/"))
        if key not in seen:
            seen.add(key)
            have.append(p)
    os.environ["PATH"] = os.pathsep.join(have)


def candidates(name: str) -> list:
    """Every installed copy of `name`: the app's own venv first, then the PATH hit, then known install locations."""
    own = pytools_exe(name) or bin_exe(name)
    out = [own] if own else []
    found = shutil.which(name)
    if found and os.path.isabs(found):   # Windows looks in the current folder first (a relative hit): never run a tool from there
        out.append(found)
    if os.name != "nt":
        extra = os.pathsep.join(os.path.expanduser(d) for d in _POSIX_DIRS)
        hit = shutil.which(name, path=extra)
        if hit and hit not in out:
            out.append(hit)
    for pattern in _EXTRA.get(name, []):
        out += [h for h in glob.glob(os.path.expandvars(pattern)) if h not in out]
    return out


def which(name: str) -> Optional[str]:
    """PATH lookup first, then known install locations. None if not installed."""
    return next(iter(candidates(name)), None)

