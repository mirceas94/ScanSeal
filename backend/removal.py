"""
Removes the packages the Security Agent uninstaller cannot remove without admin rights (plan 10.11).

winget runs an MSI uninstall as `msiexec /x <code> /quiet` without asking for admin rights, and a quiet MSI cannot ask
for them itself, so Node.js, Java and Temurin failed from the (non-admin) uninstaller. Nmap and ZAP register no quiet
uninstall command, so winget opened their own windows; Git's quiet command is /SILENT, which still shows progress. packaging/installer.iss therefore starts, once and elevated (one
Windows permission prompt):

    SecurityAgent.exe --remove-packages <result file> <id> <id> ...

Only ids in WINGET or DIRECT are acted on, in the order given; any other id is reported as skipped. The command line
comes from installed-tools.txt, which the user can write, so nothing from it is ever run: only these fixed commands and
uninstallers under Program Files (writable by admins only). One `<id>|<code>` line per id goes to the result file.
"""

import glob
import os
import shutil
import subprocess
import time
from typing import Callable, Dict, List, Sequence, Tuple

from tools.binpath import which
from tools.registry import BY_NAME, GIT_WINGET, JAVA_WINGET, NPCAP, PYLAUNCHER_WINGET, TEMURIN_WINGET

WINGET_GONE = -1978335212       # 0x8A150014: no installed package matched; already gone counts as done
SKIPPED = -2                    # not an id this helper removes
WAIT = 180                      # seconds an uninstaller may take to delete itself

WINGET = (BY_NAME["npm"].winget, JAVA_WINGET, TEMURIN_WINGET, PYLAUNCHER_WINGET)
# id -> (folders that may hold its uninstaller, uninstaller name, quiet switches, empty folder it leaves behind)
DIRECT: Dict[str, Tuple[Tuple[str, ...], str, Tuple[str, ...], str]] = {
    BY_NAME["nmap"].winget: ((r"%ProgramFiles(x86)%\Nmap", r"%ProgramFiles%\Nmap"), "uninstall.exe", ("/S",), ""),
    NPCAP: ((r"%ProgramFiles%\Npcap",), "uninstall.exe", ("/S",), ""),   # silent uninstall works in every edition (npcap.com guide)
    BY_NAME["zap"].winget: ((r"%ProgramFiles%\ZAP\Zed Attack Proxy",), "uninstall.exe", ("-q",), r"%ProgramFiles%\ZAP"),   # install4j: -q
    # Git registers "unins00N.exe /SILENT", which shows a progress window; /VERYSILENT shows none. The live one has a .dat.
    GIT_WINGET: ((r"%ProgramFiles%\Git",), "unins*.exe", ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"), ""),
}


# Files the package's own uninstaller does not track (seen on a clean VM, plan 10.11): deleted by exact name after a good
# uninstall, so the folder can go. Any other file in the folder is the user's and keeps it.
JUNK = {NPCAP: ("install.log", "NPFInstall.log"), BY_NAME["zap"].winget: ("ZAP.desktop",)}


def _run(cmd: List[str]) -> int:
    try:
        return subprocess.run(cmd, capture_output=True, timeout=600, stdin=subprocess.DEVNULL,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode
    except Exception:
        return -1


def _no_files(path: str) -> bool:
    return all(not files for _, _, files in os.walk(path))


def _is_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return os.path.islink(path) or bool(getattr(st, "st_file_attributes", 0) & 0x400)


def _remove_empty_winget_folders(pkg: str, sleep=time.sleep) -> None:
    """Winget portable packages (Trivy, Gitleaks, Hadolint, ShellCheck, ...) leave empty folders in
    %LOCALAPPDATA%\\Microsoft\\WinGet\\Packages\\<pkg>_*. Mirror installer.iss RemoveEmptyWingetFolders:
    delete only plain directories with no files left inside, never through links/junctions."""
    local = os.environ.get("LOCALAPPDATA")
    if not local or not pkg or any(c in pkg for c in r'\/:*?"<>|'):
        return
    base = os.path.join(local, "Microsoft", "WinGet", "Packages")
    if not os.path.isdir(base):
        return
    for folder in glob.glob(os.path.join(glob.escape(base), glob.escape(pkg) + "_*")):
        if not os.path.isdir(folder) or _is_reparse(folder) or not _no_files(folder):
            continue
        shutil.rmtree(folder, ignore_errors=True)
        if os.path.isdir(folder):
            sleep(2)
            if not _is_reparse(folder) and _no_files(folder):
                shutil.rmtree(folder, ignore_errors=True)


def remove_winget(pkg: str, run: Callable[[List[str]], int] = _run, sleep=time.sleep) -> int:
    winget = which("winget")
    if not winget:
        return -1
    rc = -1
    for _ in range(3):      # two Windows Installer packages in a row can collide (1618): try again
        rc = run([winget, "uninstall", "--id", pkg, "--exact", "--silent", "--disable-interactivity", "--accept-source-agreements"])
        if rc in (0, WINGET_GONE):
            _remove_empty_winget_folders(pkg, sleep=sleep)
            return 0
        sleep(5)
    return rc


def remove_direct(pkg: str, run: Callable[[List[str]], int] = _run, sleep=time.sleep) -> int:
    """Run the package's own uninstaller with its quiet switches. NSIS and Inno uninstallers copy themselves to TEMP and
    return at once, so success is the uninstaller being gone, not the exit code. Not installed counts as done."""
    dirs, name, switches, leftover = DIRECT[pkg]
    for d in (os.path.expandvars(x) for x in dirs):
        found = sorted(glob.glob(os.path.join(glob.escape(d), name)))
        if name != "uninstall.exe":     # Inno: only the uninstaller whose .dat sits beside it is the current one
            found = [p for p in found if os.path.isfile(p[:-4] + ".dat")]
        if not found:
            continue
        exe = found[-1]
        rc = run([exe, *switches])
        for _ in range(WAIT):
            if not os.path.isfile(exe):
                break
            sleep(1)
        if os.path.isfile(exe):
            return rc or 1
        for fn in JUNK.get(pkg, ()):
            try:
                os.remove(os.path.join(d, fn))
            except OSError:
                pass
        for empty in (d, os.path.expandvars(leftover) if leftover else ""):
            if empty and os.path.isdir(empty) and _no_files(empty):     # only folders with no file left in them
                shutil.rmtree(empty, ignore_errors=True)
    return 0


def remove_packages(ids: Sequence[str], run: Callable[[List[str]], int] = _run, sleep=time.sleep) -> List[Tuple[str, int]]:
    out = []
    for pkg in dict.fromkeys(ids):
        if pkg in WINGET:
            out.append((pkg, remove_winget(pkg, run, sleep)))
        elif pkg in DIRECT:
            out.append((pkg, remove_direct(pkg, run, sleep)))
        else:
            out.append((pkg, SKIPPED))
    return out


def main(result_file: str, ids: Sequence[str]) -> int:
    results = remove_packages(ids)
    tmp = result_file + ".tmp"      # the installer polls for result_file: it must appear whole
    with open(tmp, "w", encoding="ascii", errors="replace", newline="") as f:
        f.writelines(f"{p}|{rc}\r\n" for p, rc in results)
    os.replace(tmp, result_file)
    return 0 if all(rc == 0 for _, rc in results) else 1
