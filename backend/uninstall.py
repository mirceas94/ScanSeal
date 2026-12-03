"""Plan 9.19: remove a tool the app installed itself, from the Tools screen.

Step 1: download tools ({app}\\bin\\<tool>) and pip tools ({app}\\pytools\\<pip>). No admin needed, done at once.
Step 2: winget tools. Only a tool the app's manifest (installed-tools.txt) lists is removed: a copy you had before is never
ours. Nmap, ZAP and Node need one Windows permission prompt: the app starts itself again elevated with the same
`--remove-packages` helper the uninstaller uses (backend/removal.py). The other winget tools are per-user and need none.

The request carries only a tool name and one yes/no for the tool's data folders. Every path and package id comes from the
registry or from the fixed lists below, never from the request or from the manifest (which the user can edit: it only
says "we installed this"). Scan history and findings are never touched.
"""
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from backend import removal
from backend.installer import COMPANIONS, MANIFEST
from scanners.repo import remove_tree
from tools import binpath
from tools.registry import BY_NAME, DOWNLOADS, GIT_WINGET, JAVA_WINGET, TEMURIN_WINGET, clear_cache, resolve

# package id -> tools that cannot run without it. A package is never removed while one of those is installed.
DEPENDENTS: Dict[str, Tuple[str, ...]] = {JAVA_WINGET: ("zap",), TEMURIN_WINGET: ("zap",), GIT_WINGET: ("gitleaks",)}
ELEVATED = set(removal.WINGET) | set(removal.DIRECT)     # these need the Windows permission prompt
DECLINED = 1223                                          # ERROR_CANCELLED: the permission prompt was declined


class RemoveError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


def _under(base: Optional[str], *parts: str) -> Optional[str]:
    return os.path.join(base, *parts) if base else None


def _data_paths(name: str) -> List[str]:
    """The folders a tool makes outside the app folder (templates, caches, settings). Read from the environment on each call."""
    home, roaming, local = os.path.expanduser("~"), os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")
    table: Dict[str, List[Optional[str]]] = {
        # VM run 4: nuclei also writes Local\nuclei; katana and dalfox write their settings under ~/.config
        "nuclei": [_under(roaming, "nuclei"), _under(roaming, "uncover"), _under(local, "nuclei"), _under(home, "nuclei-templates")],
        "httpx": [_under(roaming, "httpx")],
        "katana": [_under(roaming, "katana"), _under(home, ".config", "katana")],
        "dalfox": [_under(home, ".config", "dalfox")],
        "semgrep": [_under(home, ".semgrep"), _under(home, ".cache", "semgrep_version")],
        "checkov": [_under(local, "checkov")],
        "trivy": [_under(local, "trivy")],
        "grype": [_under(local, "cache", "grype")],
        "ffuf": [_under(local, "ffuf")],
        # seen on this PC and a clean VM: sqlmap keeps its history, syft its catalog cache, ZAP its caches and the home ScanSeal gives it
        "sqlmap": [_under(local, "sqlmap")],
        "syft": [_under(local, "cache", "syft")],
        "zap": [_under(local, "org.graalvm.polyglot"), _under(home, ".cache", "selenium"), _under(home, ".scanseal", "zap")],
    }
    return [p for p in table.get(name, []) if p and os.path.lexists(p)]


def _inside(path: str, root: Optional[str]) -> bool:
    if not root:
        return False
    try:
        return os.path.commonpath([os.path.realpath(path), os.path.realpath(root)]) == os.path.realpath(root)
    except ValueError:      # another drive
        return False


def _link(path: str) -> bool:
    """A symlink or a junction: deleting through it could reach a folder that is not ours."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return os.path.islink(path) or bool(getattr(st, "st_file_attributes", 0) & 0x400)   # 0x400: reparse point (junction, Windows symlink)


def _listed(manifest: Optional[Path]) -> set:
    """Package ids the manifest says the app installed (`kind|id|title` lines)."""
    if not manifest:
        return set()
    try:
        text = Path(manifest).read_text(encoding="ascii", errors="replace")
    except OSError:
        return set()
    return {p[1] for p in (ln.split("|") for ln in text.splitlines()) if len(p) > 1}


def _unlist(manifest: Path, ids: set) -> None:
    """Drop the lines of removed packages, so the uninstaller does not try them again."""
    try:
        text = Path(manifest).read_text(encoding="ascii", errors="replace")
        keep = [ln for ln in text.splitlines() if ln.split("|")[1:2] == [] or ln.split("|")[1] not in ids]
        with open(manifest, "w", encoding="ascii", errors="replace", newline="") as f:
            f.writelines(ln + "\r\n" for ln in keep)
    except OSError:
        pass


def _run_elevated(args: List[str], timeout_s: int = 1800) -> int:
    """Start this program again with the Windows permission prompt (ShellExecuteEx "runas") and wait for it.
    0 = it ran (its result file says what it did); 1223 = the prompt was declined; another number = Windows could not start it."""
    import ctypes
    from ctypes import wintypes

    class Info(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", ctypes.c_ulong), ("hwnd", wintypes.HWND), ("lpVerb", wintypes.LPCWSTR),
                    ("lpFile", wintypes.LPCWSTR), ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE), ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                    ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD), ("hIcon", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    shell, kernel = ctypes.WinDLL("shell32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    shell.ShellExecuteExW.argtypes = [ctypes.POINTER(Info)]
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    info = Info()
    info.cbSize, info.fMask, info.lpVerb, info.lpFile = ctypes.sizeof(Info), 0x40, "runas", sys.executable   # 0x40: keep the process handle
    info.lpParameters, info.nShow = subprocess.list2cmdline(args), 0
    if not shell.ShellExecuteExW(ctypes.byref(info)):
        return ctypes.get_last_error() or 1
    kernel.WaitForSingleObject(info.hProcess, timeout_s * 1000)
    kernel.CloseHandle(info.hProcess)
    return 0


class Remover:
    def __init__(self, busy: Callable[[], bool] = lambda: False, installing: Callable[[], bool] = lambda: False,
                 manifest: Optional[Path] = MANIFEST, elevate: Callable[[List[str]], int] = _run_elevated,
                 run: Callable[[List[str]], int] = removal._run, installed: Optional[Callable[[str], bool]] = None):
        self._busy = busy               # a scan is running: it may be using the tool
        self._installing = installing   # an install or update is running: it may be writing the same folder
        self._manifest = manifest       # only the installed app has one: a dev run records nothing, so removes no winget tool
        self._elevate, self._run = elevate, run
        self._installed = installed or (lambda n: bool(resolve(BY_NAME[n])))
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}

    def status(self) -> dict:
        with self._lock:
            return dict(self._state)

    def running(self) -> bool:
        return self.status().get("state") == "running"

    # ---- what would go ------------------------------------------------------------------------------------------
    def _folder(self, name: str) -> str:
        spec = BY_NAME[name]
        # Use canonical registry constants (never raw request strings) when constructing filesystem paths.
        kind, leaf = ("bin", spec.name) if spec.name in DOWNLOADS else ("pytools", spec.pip)
        if not binpath.APP_DIR:
            raise RemoveError(409, f"{spec.title} was not installed by ScanSeal, so it is not removed here.")
        root = os.path.join(binpath.APP_DIR, kind)
        folder = os.path.join(root, leaf)
        if not os.path.lexists(folder):
            raise RemoveError(409, f"{spec.title} was not installed by ScanSeal (no copy in {folder}). "
                                   "A copy you installed yourself is left alone.")
        if _link(folder) or not os.path.isdir(folder) or not _inside(folder, root) or os.path.realpath(folder) == os.path.realpath(root):
            raise RemoveError(409, f"{folder} is not a plain folder inside the app folder. Nothing was deleted.")
        return folder

    def _packages(self, name: str) -> Tuple[List[Tuple[str, str]], List[str]]:
        """(packages to uninstall as (id, title), notes about what is kept) for a winget tool."""
        spec = BY_NAME[name]
        listed = _listed(self._manifest)
        if self._manifest is None:
            raise RemoveError(409, f"{spec.title} can be removed only from the installed ScanSeal, which keeps a list of what it installed.")
        if spec.winget not in listed:
            raise RemoveError(409, f"ScanSeal did not install {spec.title} (it is not in its list), so it is not removed here. "
                                   "Remove it in Windows Settings > Apps if you want it gone.")
        users = [BY_NAME[d].title for d in DEPENDENTS.get(spec.winget, ()) if d != name and self._installed(d)]
        if users:
            raise RemoveError(409, f"{spec.title} is needed by {', '.join(users)}. Remove that first.")
        pkgs, notes = [(spec.winget, spec.title)], []
        comp = COMPANIONS.get(name)
        if comp and comp[1] in listed:      # it came with the tool, and the manifest says we installed it
            kept = [BY_NAME[d].title for d in DEPENDENTS.get(comp[1], ()) if d != name and self._installed(d)]
            if kept:
                notes.append(f"{comp[2]} stays: {', '.join(kept)} needs it.")
            else:
                pkgs.append((comp[1], comp[2]))
        return pkgs, notes

    def plan(self, name: str) -> dict:
        """What a removal would delete, for the confirm dialog. Deletes nothing."""
        spec = BY_NAME.get(name)
        if not spec:
            raise RemoveError(404, f"Unknown tool: {name}")
        canon = spec.name
        data = [p for p in _data_paths(canon) if not _link(p)]
        if canon in DOWNLOADS or spec.pip:
            return {"tool": canon, "folder": self._folder(canon), "packages": [], "elevated": False, "notes": [], "data": data}
        if spec.winget:
            pkgs, notes = self._packages(canon)
            return {"tool": canon, "folder": "", "packages": [{"id": i, "title": t} for i, t in pkgs],
                    "elevated": any(i in ELEVATED for i, _ in pkgs), "notes": notes, "data": data}
        raise RemoveError(409, f"{spec.title} was not installed by ScanSeal, so it is not removed here.")

    def can_remove(self, name: str) -> bool:
        """For the Remove button on a winget tool: the manifest lists it and nothing else needs it."""
        try:
            return bool(self.plan(name)["packages"])
        except RemoveError:
            return False

    # ---- removing -----------------------------------------------------------------------------------------------
    def remove(self, name: str, delete_data: bool = False) -> dict:
        with self._lock:
            if self._busy():
                raise RemoveError(409, "A scan is running. Remove the tool when it finishes.")
            if self._installing():
                raise RemoveError(409, "An install is running. Remove the tool when it finishes.")
            if self._state.get("state") == "running":
                raise RemoveError(409, f"{self._state['tool']} is still being removed. Wait for it to finish.")
            p = self.plan(name)
            if p["packages"]:
                self._state = {"state": "running", "tool": name, "started": time.time(), "output": "", "removed": [], "data": []}
                snapshot = dict(self._state)
                threading.Thread(target=self._work_packages, args=(name, p, delete_data), daemon=True).start()
                return snapshot
            removed = [p["folder"]]
            remove_tree(p["folder"])
            if os.path.lexists(p["folder"]):
                raise RemoveError(500, f"Could not delete {p['folder']}: a file in it may be in use. Close any program using it and try again.")
            clear_cache()       # the tool is gone even if its data below cannot be deleted
            data = self._delete_data(p) if delete_data else []
        return {"state": "done", "tool": name, "removed": removed, "data": data}

    @staticmethod
    def _delete_data(p: dict) -> List[str]:
        out, stuck = [], []
        for d in p["data"]:
            try:
                if os.path.isdir(d):
                    remove_tree(d)
                else:
                    os.remove(d)
            except OSError:
                pass
            (stuck if os.path.lexists(d) else out).append(d)
        if stuck:       # the tool itself is gone by now: say which data stayed instead of a bare server error
            raise RemoveError(500, "The tool was removed, but this data could not be deleted (a file may be in use): " + ", ".join(stuck))
        return out

    def _uninstall(self, ids: List[str]) -> Dict[str, int]:
        """Exit code per package id: the ones that need admin rights go through one elevated helper, the rest run as this user."""
        codes: Dict[str, int] = {}
        elevated = [i for i in ids if i in ELEVATED]
        for pkg in (i for i in ids if i not in ELEVATED):
            codes[pkg] = removal.remove_winget(pkg, self._run)
        if elevated:
            folder = tempfile.mkdtemp()
            result = os.path.join(folder, "removed.txt")
            try:
                launched = self._elevate(["--remove-packages", result, *elevated])
                try:
                    lines = Path(result).read_text(encoding="ascii", errors="replace").splitlines()
                except OSError:
                    lines = []
                done = {a: b for a, _, b in (ln.partition("|") for ln in lines)}
                for pkg in elevated:
                    try:
                        codes[pkg] = int(done[pkg])
                    except (KeyError, ValueError):
                        codes[pkg] = DECLINED if launched == DECLINED else (launched or -1)
            finally:
                shutil.rmtree(folder, ignore_errors=True)
        return codes

    def _work_packages(self, name: str, p: dict, delete_data: bool) -> None:
        end: dict = {}
        try:
            titles = {x["id"]: x["title"] for x in p["packages"]}
            codes = self._uninstall(list(titles))
            ok = {i for i, c in codes.items() if c == 0}
            if ok and self._manifest:
                _unlist(self._manifest, ok)
            bad = [f"{titles[i]} ({'permission prompt declined' if c == DECLINED else c})" for i, c in codes.items() if c != 0]
            if codes.get(BY_NAME[name].winget) == 0:
                data = self._delete_data(p) if delete_data else []
                end = {"state": "done", "output": ("Not removed: " + ", ".join(bad)) if bad else "", "removed": [titles[i] for i in titles if i in ok],
                       "data": data}
            else:
                end = {"state": "failed", "output": "Not removed: " + ", ".join(bad) + ". Nothing else was changed."}
        except Exception as e:      # a crash must not leave the state stuck on "running"
            end = {"state": "failed", "output": f"The removal stopped: {e}"}
        clear_cache()
        with self._lock:
            self._state = {**self._state, **end}
