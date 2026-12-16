"""
Installs a missing scanner with winget, only when the user asks.

The command is built here from the tool registry (never from anything the browser sends): the client names a
tool, the server maps it to a fixed winget package id and runs `winget install --id <id> --exact ...` as an
argument list, no shell. One install at a time; the result is kept in memory for the UI to poll.
A pip tool is installed (and repaired) into the app's own venv, {app}\\pytools\\<tool>, with a Python 3.10 to 3.13 found in the
registry, and updated with that venv's pip. Updating a copy the user installed makes that venv too and leaves theirs alone.
A tool with no package (nuclei, httpx, trufflehog, dalfox) is downloaded from one pinned GitHub release file, checked against
its pinned SHA-256 before the archive is opened, and only its exe is saved, as {app}\\bin\\<tool>\\<tool>.exe (plan 10.10).
"""

import hashlib
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from tools import binpath
from tools.binpath import which
from tools.registry import (BY_NAME, DOWNLOADS, JAVA_TITLE, JAVA_WINGET, NPCAP, PYLAUNCHER_WINGET, PYTHON_MAX, PYTHON_MIN,
                            PYTHON_USER_OVERRIDE, PYTHON_WINGET, TEMURIN_WINGET, TOOLS, clear_cache, winget_args)

WINGET_NO_UPDATE = -1978335189     # 0x8A15002B, APPINSTALLER_CLI_ERROR_UPDATE_NOT_APPLICABLE

_BAR = re.compile(r"[█▒░▓]|^[\s\d.%KMGB/]+$")   # winget progress bars and byte counters
TIMEOUT = 1200      # an installer can wait on a Windows permission prompt; give up after 20 minutes
_CTRL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
# The uninstaller (packaging/installer.iss) removes only what this file lists. Only an installed app has one: a dev run
# has no install folder, so nothing is recorded.
MANIFEST = Path(sys.executable).parent / "installed-tools.txt" if getattr(sys, "frozen", False) else None


def targets() -> Dict[str, str]:
    """Tool name -> winget package id. Java is not a scanner but ZAP cannot run without it."""
    return {**{t.name: t.winget for t in TOOLS if t.winget}, "java": JAVA_WINGET}


def titles() -> Dict[str, str]:
    return {**{t.name: t.title for t in TOOLS if t.winget}, "java": JAVA_TITLE}


def remember(manifest: Path, pkg: str, title: str, kind: str = "winget") -> None:
    """Add `<kind>|<pkg>|<title>`, the installer's own line format, once per package."""
    try:
        old = manifest.read_text(encoding="ascii", errors="replace")
    except FileNotFoundError:
        old = ""
    if any(ln.split("|")[1:2] == [pkg] for ln in old.splitlines()):
        return
    with open(manifest, "a", encoding="ascii", errors="replace", newline="") as f:
        f.write(f"{kind}|{pkg}|{title}\r\n")


# Packages a tool's own install brings along (plan 10.11): (kind, id, title), recorded only when absent before.
# Titles match packaging/installer.iss KnownTitle. Npcap has no winget package: its uninstaller is the proof.
COMPANIONS = {"zap": ("winget", TEMURIN_WINGET, "Java 17 (Temurin, came with ZAP)"), "nmap": ("exe", NPCAP, "Npcap")}
NPCAP_UNINSTALL = os.path.expandvars(r"%ProgramFiles%\Npcap\uninstall.exe")


def _clean_env() -> dict:
    """The child's environment without PYTHONHOME / PYTHONPATH: either would point a venv's python at the wrong library."""
    return {k: v for k, v in os.environ.items() if k.upper() not in ("PYTHONHOME", "PYTHONPATH")}


def _registry_pythons() -> List[Tuple[Tuple[int, int], str]]:
    """((3, minor), python.exe) for every Python registered under PEP 514: the user's first, then the machine's."""
    if os.name != "nt":
        return []
    import winreg
    out = []
    for hive, view in ((winreg.HKEY_CURRENT_USER, 0), (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
                       (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY)):
        try:
            root = winreg.OpenKey(hive, r"Software\Python\PythonCore", 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            i = 0
            while True:
                try:
                    tag = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                m = re.fullmatch(r"3\.(\d+)(-32|-64|-arm64)?", tag)    # "3.13t" (free-threaded) never matches
                if not m:
                    continue
                try:
                    with winreg.OpenKey(root, tag + r"\InstallPath") as k:
                        try:
                            exe = winreg.QueryValueEx(k, "ExecutablePath")[0]
                        except OSError:
                            exe = os.path.join(winreg.QueryValueEx(k, "")[0], "python.exe")
                except OSError:
                    continue
                out.append(((3, int(m.group(1))), exe))
    return out


def _python_works(exe: str) -> bool:
    """Ask the interpreter itself: a registry entry can point at a deleted or broken install."""
    if not os.path.isfile(exe):
        return False
    check = f"import sys; sys.exit(not {PYTHON_MIN} <= sys.version_info[:2] <= {PYTHON_MAX})"
    try:
        return subprocess.run([exe, "-c", check], capture_output=True, timeout=20, env=_clean_env(), stdin=subprocess.DEVNULL,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).returncode == 0
    except Exception:
        return False


def _python_version(exe: str) -> tuple:
    """(major, minor) of this interpreter, (0, 0) if it cannot be asked."""
    try:
        r = subprocess.run([exe, "-c", "import sys; print(*sys.version_info[:2])"], capture_output=True, text=True, timeout=20,
                           env=_clean_env(), stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return tuple(int(x) for x in r.stdout.split()[:2])
    except Exception:
        return (0, 0)


def find_python(read=_registry_pythons, works=_python_works) -> Optional[str]:
    """Python 3.10 to 3.13 from the registry, newest first, as the installer finds it (packaging/installer.iss FindPython).
    Never from PATH: the Windows Store "python" stub is on PATH but never registered. Newer than 3.13 is skipped:
    the pip tools' wheels lag behind (checkov failed on 3.15)."""
    found = [(v, exe) for v, exe in read() if PYTHON_MIN <= v <= PYTHON_MAX]
    for _, exe in sorted(found, key=lambda c: c[0], reverse=True):     # stable: the user's copy before the machine's
        if works(exe):
            return exe
    return None


# GitHub answers a release download with a redirect to its file host. The hash is pinned, so this is only a second fence.
_DL_HOSTS = {"github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"}


class _GitHubOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        u = urllib.parse.urlsplit(newurl)
        if u.scheme != "https" or u.hostname not in _DL_HOSTS:
            raise urllib.error.URLError(f"refused a redirect to {u.scheme}://{u.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": "scanseal"})
    return urllib.request.build_opener(_GitHubOnly).open(req, timeout=30)   # noqa: S310 (fixed https URL, checked by the caller)


def _copy_member(archive: str, url: str, member: str, out: str) -> None:
    """Copy the one file named `member` (in any folder) out of the archive into `out`. Never extractall: no path in the
    archive is ever used, so a "../" name cannot write anywhere."""
    def base(n: str) -> str:
        return posixpath.basename(n.replace("\\", "/"))
    if url.endswith(".exe"):        # the release file is the program itself (checked against its SHA-256 already)
        shutil.copyfile(archive, out)
    elif url.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            hits = [i for i in z.infolist() if not i.is_dir() and base(i.filename) == member]
            if len(hits) != 1:
                raise ValueError(f"expected one {member} in the archive, found {len(hits)}")
            with z.open(hits[0]) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)
    else:
        with tarfile.open(archive, "r:gz") as t:
            hits = [m for m in t.getmembers() if m.isfile() and base(m.name) == member]
            if len(hits) != 1:
                raise ValueError(f"expected one {member} in the archive, found {len(hits)}")
            with t.extractfile(hits[0]) as src, open(out, "wb") as dst:
                shutil.copyfileobj(src, dst)


def download_tool(name: str, root: str, get: Callable[[str], object] = _open) -> dict:
    """Download the pinned release file of `name` into `root`, check its size and SHA-256, and save its exe as
    root\\<name>\\<name>.exe. A failed check deletes the file; a tool already there is replaced only by a good copy."""
    d = DOWNLOADS[name]
    if not d.url.startswith("https://github.com/") or "/releases/download/" not in d.url:
        return {"state": "failed", "returncode": None, "output": "The download address is not a GitHub release file."}
    os.makedirs(root, exist_ok=True)
    folder = os.path.join(root, name)
    fd, part = tempfile.mkstemp(dir=root, suffix=".part")
    new = os.path.join(folder, name + ".exe.new")
    try:
        h, n = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as f, get(d.url) as r:
            while True:
                chunk = r.read(1 << 16)
                if not chunk:
                    break
                n += len(chunk)
                if n > d.size:
                    raise ValueError(f"the download is larger than the expected {d.size} bytes")
                h.update(chunk)
                f.write(chunk)
        if n != d.size or h.hexdigest() != d.sha256:
            raise ValueError(f"the file does not match its pinned SHA-256 ({n} bytes, {h.hexdigest()}). It was deleted.")
        os.makedirs(folder, exist_ok=True)
        _copy_member(part, d.url, d.member, new)
        os.replace(new, os.path.join(folder, name + ".exe"))
        return {"state": "done", "returncode": 0, "output": f"Downloaded {d.url.rsplit('/', 1)[1]}, SHA-256 matched, saved {d.member}."}
    except Exception as e:      # network, disk, a bad archive: the user sees why
        try:
            os.remove(new)
        except OSError:
            pass
        try:
            os.rmdir(folder)        # only when empty: a working older copy stays
        except OSError:
            pass
        return {"state": "failed", "returncode": None, "output": f"Could not download {name}: {e}"}
    finally:
        try:
            os.remove(part)
        except OSError:
            pass


class InstallError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Installer:
    def __init__(self, runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None, winget_path=which,
                 busy: Callable[[], bool] = lambda: False, manifest: Optional[Path] = MANIFEST,
                 python: Callable[[], Optional[str]] = find_python, download: Callable[[str, str], dict] = download_tool):
        self._download = download
        self._run = runner or self._winget
        self._python = python
        self._manifest = manifest
        self._which = winget_path
        self._busy = busy       # true while a scan runs: an upgrade would replace a binary the scan is using
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}

    @staticmethod
    def _winget(cmd: List[str]) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL, env=_clean_env(),
                              timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def status(self) -> dict:
        with self._lock:
            s = dict(self._state)
            if "queue" in s:
                s["queue"] = [dict(x) for x in s["queue"]]
            return s

    def _steps(self, name: str, upgrade: bool, exe: str, py: Optional[str], alone: bool) -> dict:
        """What installing (or updating) one tool runs, built from the registry only. A pip tool goes into its own venv,
        {app}\\pytools\\<pkg> (plan 10.7/10.9); installing it again rebuilds that venv, which is also the repair."""
        spec = BY_NAME.get(name)
        canon = spec.name if spec else ("java" if name == "java" else name)
        if canon in DOWNLOADS:
            return {"cmds": [], "venv": "", "record": None, "download": canon}
        venv_py = binpath.pytools_python(spec.pip) if spec and spec.pip else None
        if upgrade and venv_py:
            return {"cmds": [[venv_py, "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", "--no-cache-dir", spec.pip_arg]], "venv": "", "record": None}
        if spec and spec.pip and not spec.winget:      # an update with no venv yet (the user's own copy is in use) makes the app's copy
            venv = os.path.join(binpath.APP_DIR, "pytools", spec.pip)
            need_py = (not py) or (bool(spec.py_min) and _python_version(py) < spec.py_min)
            if need_py:
                if exe:
                    return {"cmds": [], "venv": venv, "record": None, "need_python": True, "winget": exe,
                            "py_min": spec.py_min, "pip_arg": spec.pip_arg}
                if not py:
                    msg = f"No Python 3.10 to 3.13 was found. Install it first (winget install --id {PYTHON_WINGET} --exact), then try again."
                else:
                    msg = f"{spec.title} needs Python {spec.py_min[0]}.{spec.py_min[1]} or newer. Install it first (winget install --id {PYTHON_WINGET} --exact), then try again."
                if alone:
                    raise InstallError(409, msg)
                return {"cmds": [], "venv": "", "record": None, "error": msg}   # in a batch only this tool fails
            vpy = os.path.join(venv, "Scripts", "python.exe")
            return {"cmds": [[py, "-m", "venv", "--clear", venv], [vpy, "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", spec.pip_arg]],
                    "venv": venv, "record": None}
        # --silent: the package's own installer shows no window; the app's Tools screen is the only progress display
        return {"cmds": [[exe, "upgrade" if upgrade else "install"] + winget_args(targets()[name])[2:] + ["--silent", "--disable-interactivity"]], "venv": "",
                "record": None if upgrade else name}

    def _plan(self, names: List[str], upgrade: bool) -> Dict[str, dict]:
        """Refuse before anything runs: an unknown tool, no winget when one is needed, an update during a scan."""
        ids = targets()
        # Map every incoming name to its canonical registry constant so tainted strings never reach filesystem helpers.
        allowed = {**{t.name: t.name for t in TOOLS}, "java": "java"}
        if not names or any(n not in allowed for n in names):
            raise InstallError(404, "ScanSeal cannot install or update one of these tools itself. Use the command shown.")
        canon_names = [allowed[n] for n in names]
        own_pip = {n for n in canon_names if n in BY_NAME and BY_NAME[n].pip and not BY_NAME[n].winget}
        own_dl = {n for n in canon_names if n in DOWNLOADS} if binpath.APP_DIR and os.name == "nt" else set()
        # a download is pinned: "update" fetches the version this app ships (checksum-checked), never a newer one
        new_venv = {n for n in own_pip if not (upgrade and binpath.pytools_python(BY_NAME[n].pip))}     # the rest only need their venv's pip
        ok = {n for n in canon_names if n in ids or n in own_dl or (n in own_pip and (n not in new_venv or (binpath.APP_DIR and os.name == "nt")))}
        if any(n not in ok for n in canon_names):
            raise InstallError(404, "ScanSeal cannot install or update one of these tools itself. Use the command shown.")
        exe = ""
        need_winget = any(n not in own_pip and n not in own_dl for n in canon_names)
        if need_winget or new_venv:
            exe = self._which("winget") or ""
        if need_winget and not exe:
            raise InstallError(409, "winget was not found on this computer. Install the tools by hand with the commands shown.")
        if upgrade and self._busy():
            raise InstallError(409, "A scan is running. Update after it ends: an update replaces files the scan is using.")
        py = self._python() if new_venv else None      # looked up once: it runs each Python it finds
        return {n: self._steps(n, upgrade, exe, py, len(canon_names) == 1) for n in canon_names}

    def start(self, name: str) -> dict:
        plan = self._plan([name], upgrade=False)
        with self._lock:
            if self._state.get("state") == "running":
                raise InstallError(409, f"{self._state['tool']} is still installing. Wait for it to finish.")
            self._state = {"state": "running", "tool": name, "started": time.time(), "output": "", "returncode": None}
            snapshot = dict(self._state)
        threading.Thread(target=self._work, args=(plan[name],), daemon=True).start()
        return snapshot

    def start_many(self, names: List[str], upgrade: bool = False) -> dict:
        """Install (or, with upgrade, update) several tools one after another. A failed tool is marked and the rest still run."""
        names = list(dict.fromkeys(names))      # a tool twice would install twice
        plan = self._plan(names, upgrade)
        with self._lock:
            if self._state.get("state") == "running":
                raise InstallError(409, f"{self._state['tool']} is still installing. Wait for it to finish.")
            self._state = {"state": "running", "tool": names[0], "started": time.time(), "output": "", "returncode": None,
                           "queue": [{"tool": n, "state": "waiting", "output": ""} for n in names]}
            snapshot = {**self._state, "queue": [dict(x) for x in self._state["queue"]]}
        threading.Thread(target=self._work_many, args=(plan,), daemon=True).start()
        return snapshot

    def _work_many(self, plan: Dict[str, dict]) -> None:
        for i, (name, step) in enumerate(plan.items()):
            with self._lock:
                self._state["tool"] = name
                self._state["queue"][i]["state"] = "running"
            end = self._install(step)
            clear_cache()
            with self._lock:
                self._state["queue"][i].update({k: end[k] for k in ("state", "output", "note") if k in end})
        with self._lock:
            q = self._state["queue"]
            self._state["state"] = "done" if all(x["state"] == "done" for x in q) else "failed"
            self._state["output"] = "; ".join(f"{x['tool']} failed" for x in q if x["state"] == "failed")

    def _work(self, step: dict) -> None:
        end = self._install(step)
        clear_cache()               # the next tool check must look again
        with self._lock:
            self._state = {**self._state, **end}

    def _present(self, exe: str, pkg: str) -> bool:
        """winget's own answer, as in the installer's check. Unsure counts as present: a tool the user had is never recorded."""
        try:
            return self._run([exe, "list", "--id", pkg, "--exact", "--accept-source-agreements"]).returncode == 0
        except Exception:
            return True

    def _install(self, step: dict) -> dict:
        """Run the steps in order, stopping at the first failure. A winget install the user did not already have goes into
        the manifest; a pip venv is not listed (the uninstaller deletes all of {app}\\pytools), and a half-made one is removed."""
        if step.get("error"):
            return {"state": "failed", "returncode": None, "output": step["error"]}
        if step.get("download"):
            return self._download(step["download"], os.path.join(binpath.APP_DIR or "", "bin"))
        if step.get("need_python"):
            py = self._python()
            py_min = step.get("py_min") or ()
            if (not py) or (py_min and _python_version(py) < py_min):
                wexe = step["winget"]
                fresh_py = self._manifest is not None and not self._present(wexe, PYTHON_WINGET)
                launcher_before = self._manifest is not None and self._present(wexe, PYLAUNCHER_WINGET)
                py_cmd = [wexe, "install"] + winget_args(PYTHON_WINGET)[2:] + [
                    "--scope", "user", "--silent", "--disable-interactivity", "--override", PYTHON_USER_OVERRIDE,
                ]
                py_end = self._run_install(py_cmd)
                if py_end["state"] != "done":
                    return py_end
                try:
                    if fresh_py:
                        remember(self._manifest, PYTHON_WINGET, "Python")
                    if self._manifest is not None and not launcher_before and self._present(wexe, PYLAUNCHER_WINGET):
                        remember(self._manifest, PYLAUNCHER_WINGET, "Python Launcher (came with Python)")
                except OSError:
                    pass
                py = self._python()
                if (not py) or (py_min and _python_version(py) < py_min):
                    return {"state": "failed", "returncode": None,
                            "output": "Python 3.13 installed, but ScanSeal could not locate it yet. Restart ScanSeal and try again."}
            venv = step["venv"]
            vpy = os.path.join(venv, "Scripts", "python.exe")
            step = {**step, "cmds": [
                [py, "-m", "venv", "--clear", venv],
                [vpy, "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", step["pip_arg"]],
            ]}
        record, cmds = step["record"], step["cmds"]
        pkg = targets().get(record) if record else None
        fresh = bool(pkg) and self._manifest is not None and not self._present(cmds[0][0], pkg)
        comp = COMPANIONS.get(record) if self._manifest is not None else None
        comp_before = comp is not None and self._has(cmds[0][0], comp)
        end: dict = {}
        for cmd in cmds:
            end = self._run_install(cmd)
            if end["state"] != "done":
                break
        if step["venv"] and end["state"] != "done":
            shutil.rmtree(step["venv"], ignore_errors=True)
        try:        # a manifest we cannot write must not turn a good install into a failure
            if fresh and end["state"] == "done":
                remember(self._manifest, pkg, titles()[record])
            if comp and not comp_before and end["state"] == "done" and self._has(cmds[0][0], comp):
                remember(self._manifest, comp[1], comp[2], comp[0])
        except OSError:
            pass
        return end

    def _has(self, exe: str, comp: tuple) -> bool:
        return os.path.isfile(NPCAP_UNINSTALL) if comp[0] == "exe" else self._present(exe, comp[1])

    def _run_install(self, cmd: List[str]) -> dict:
        prog = "pip" if cmd[1:3] == ["-m", "pip"] else "Python" if cmd[1:3] == ["-m", "venv"] else "winget"
        try:
            r = self._run(cmd)
            out = _CTRL.sub("", f"{r.stdout or ''}\n{r.stderr or ''}")
            lines = [ln.strip() for ln in out.splitlines() if ln.strip() and not set(ln.strip()) <= set("-\\|/ ") and not _BAR.search(ln.strip())]
            end = {"state": "done" if r.returncode == 0 else "failed", "returncode": r.returncode, "output": "\n".join(lines[-8:])[-800:]}
            if r.returncode != 0 and re.search(r"Errno 22.*pip-unpack", out):     # an antivirus removed the download while pip unpacked it
                end["output"] += "\nWindows Security probably removed the download. Open Protection history, allow it, then install again."
            # Windows can hand the code back signed or unsigned (2316632107); winget's own words are the fallback
            no_update = r.returncode in (WINGET_NO_UPDATE, WINGET_NO_UPDATE & 0xFFFFFFFF) or bool(
                re.search(r"No available upgrade found|No newer package versions", out))
            if cmd[1:2] == ["upgrade"] and r.returncode != 0 and no_update:
                # the Tools screen takes "newer" from the publisher's release page, which can be ahead of winget's package list
                note = "winget has no newer package yet. Try again in a few days, or update by hand from the tool's release page."
                end = {"state": "done", "returncode": r.returncode, "output": note, "note": note}
        except subprocess.TimeoutExpired:
            end = {"state": "failed", "returncode": None, "output": f"{prog} did not finish within 20 minutes and was stopped."}
        except Exception as e:      # a missing file, a permission error: the user sees why instead of a hung "running"
            end = {"state": "failed", "returncode": None, "output": f"Could not run {prog}: {e}"}
        return end
