"""
Vulnerability databases and templates (plan 9.4): how old they are, and refreshing them on request.

Trivy and Grype check for a newer database on every online scan, so they only go stale offline (Grype then refuses to run
after 5 days). Nuclei templates never refresh during a scan (the adapter passes -disable-update-check). The commands are fixed
here; the browser only names tools. One refresh runs at a time and never while a scan runs: both tools lock their database.
"""

import calendar
import re
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from backend.scan_lock import ScanLock, ScanLockBusy
from tools.registry import BY_NAME, _detect, clear_cache, resolve

TIMEOUT = 900   # a first database download can be several hundred MB
_CTRL = re.compile(r"[\x00-\x09\x0b-\x1f\x7f]")
# the timestamps are printed in UTC; anything else is left unknown rather than guessed
_TRIVY = re.compile(r"UpdatedAt:\s*(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)(?:\.\d+)?\s*\+0000 UTC")
_GRYPE = re.compile(r"Built:\s*(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z")


@dataclass(frozen=True)
class Db:
    warn_days: Optional[int]     # older than this is stale; None = no date available
    refresh: tuple               # argv after the executable


DBS: Dict[str, Db] = {
    "trivy": Db(7, ("image", "--download-db-only")),
    "grype": Db(4, ("db", "update")),            # Grype itself refuses to run after 5 days
    "nuclei": Db(None, ("-update-templates",)),  # no date shown: its output is not parsed
}


def parse_trivy(version_output: str) -> Optional[float]:
    """Unix time the Trivy database was built, from `trivy --version`."""
    m = _TRIVY.search(version_output or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")) if m else None


def parse_grype(status_output: str) -> Optional[float]:
    """Unix time the Grype database was built, from `grype db status`."""
    m = _GRYPE.search(status_output or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) if m else None


def _grype_status(path: str) -> str:
    try:
        r = subprocess.run([path, "db", "status"], capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                           encoding="utf-8", errors="replace", creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return (r.stdout or "") + (r.stderr or "")
    except Exception:
        return ""


def status(now: Optional[float] = None, grype_status: Callable[[str], str] = _grype_status) -> List[dict]:
    """One row per installed tool that has a database: when it was built and whether that is too old."""
    now = time.time() if now is None else now
    rows = []
    for name, db in DBS.items():
        path = resolve(BY_NAME[name])
        if not path:
            continue
        built = parse_trivy(_detect(BY_NAME[name])[1]) if name == "trivy" else parse_grype(grype_status(path)) if name == "grype" else None
        age = None if built is None else max(0.0, (now - built) / 86400)
        rows.append({"tool": name, "title": BY_NAME[name].title, "updated": built, "age_days": age, "warn_days": db.warn_days,
                     "stale": None if age is None or db.warn_days is None else age > db.warn_days})
    return rows


def refresh_installed(run: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None) -> List[tuple]:
    """Refresh every installed tool's database, one after another, and return (tool, ok) per tool. The installer runs this
    last so the first scan starts with current data and Grype never meets an empty database offline."""
    run, out = run or Refresher._exec, []
    for name, db in DBS.items():
        path = resolve(BY_NAME[name])
        if not path:
            continue
        try:
            out.append((name, run([path, *db.refresh]).returncode == 0))
        except Exception:
            out.append((name, False))
    clear_cache()
    return out


class RefreshError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class Refresher:
    def __init__(self, runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
                 busy: Callable[[], bool] = lambda: False, lock_name: Optional[str] = None):
        self._run = runner or self._exec
        self._busy = busy       # true while a scan runs
        self._lock_name = lock_name
        self._lock = threading.Lock()
        self._state: dict = {"state": "idle"}

    @staticmethod
    def _exec(cmd: List[str]) -> subprocess.CompletedProcess:
        return subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", stdin=subprocess.DEVNULL,
                              timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))

    def status(self) -> dict:
        with self._lock:
            s = dict(self._state)
            if "queue" in s:
                s["queue"] = [dict(x) for x in s["queue"]]
            return s

    def start(self, names: List[str]) -> dict:
        names = list(dict.fromkeys(names))
        if not names or any(n not in DBS for n in names):
            raise RefreshError(404, "No database refresh is known for one of these tools.")
        paths = {n: resolve(BY_NAME[n]) for n in names}
        missing = [n for n, p in paths.items() if not p]
        if missing:
            raise RefreshError(409, f"{', '.join(missing)} is not installed.")
        if self._busy():
            raise RefreshError(409, "A scan is running. Refresh after it ends: the tools lock their database while they scan.")
        scan_lock = ScanLock(name=self._lock_name)
        with self._lock:
            if self._state.get("state") == "running":
                raise RefreshError(409, "A refresh is already running.")
            try:
                scan_lock.acquire()
            except ScanLockBusy as e:
                raise RefreshError(409, str(e))
            self._state = {"state": "running", "tool": names[0], "started": time.time(),
                           "queue": [{"tool": n, "state": "waiting", "output": ""} for n in names]}
            snapshot = {**self._state, "queue": [dict(x) for x in self._state["queue"]]}
        try:
            threading.Thread(
                target=self._work,
                args=({n: [paths[n], *DBS[n].refresh] for n in names}, scan_lock),
                daemon=True,
            ).start()
        except BaseException:
            with self._lock:
                self._state["state"] = "failed"
            scan_lock.release()
            raise
        return snapshot

    def _work(self, cmds: Dict[str, List[str]], scan_lock: Optional[ScanLock] = None) -> None:
        try:
            for i, (name, cmd) in enumerate(cmds.items()):
                with self._lock:
                    self._state["tool"] = name
                    self._state["queue"][i]["state"] = "running"
                try:
                    r = self._run(cmd)
                    lines = [ln.strip() for ln in _CTRL.sub("", f"{r.stdout or ''}\n{r.stderr or ''}").splitlines() if ln.strip()]
                    end = ("done" if r.returncode == 0 else "failed", "\n".join(lines[-6:])[-400:])
                except subprocess.TimeoutExpired:
                    end = ("failed", "The refresh did not finish within 15 minutes and was stopped.")
                except Exception as e:
                    end = ("failed", f"Could not run the tool: {e}")
                clear_cache()       # the Trivy date comes from the cached version probe
                with self._lock:
                    self._state["queue"][i].update(state=end[0], output=end[1])
            with self._lock:
                q = self._state["queue"]
                self._state["state"] = "done" if all(x["state"] == "done" for x in q) else "failed"
        finally:
            if scan_lock is not None:
                scan_lock.release()
