"""
Scan events, progress and cancellation
======================================

ScanContext is passed through the orchestrator to every scanner. It:
- emits ScanEvents (phase_started / progress / log / finding / phase_done / error /
  cancelled / complete) to a thread-safe callback, with an overall % and ETA computed
  from phase weights;
- carries a CancelToken; run_cmd() registers child processes with it so cancel()
  kills the whole process tree immediately.

ScanCancelled derives from BaseException so the scanners' broad `except Exception`
blocks cannot swallow a cancel.
"""

import asyncio
import contextlib
import math
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Callable, List, Optional, Tuple


class ScanCancelled(BaseException):
    """Raised inside a scan when the user cancels."""


class WatchStopped(Exception):
    """run_cmd killed the process because its `watch` callback returned true."""


def kill_tree(proc: subprocess.Popen) -> None:
    """Kill a process and all its children."""
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        proc.kill()


class CancelToken:
    """Thread-safe cancel flag that also kills registered child processes."""

    def __init__(self):
        self._event = threading.Event()
        self._lock = threading.Lock()
        self._procs: List[subprocess.Popen] = []

    @property
    def cancelled(self) -> bool:
        return self._event.is_set()

    def cancel(self) -> None:
        self._event.set()
        with self._lock:
            procs = list(self._procs)
        for p in procs:
            kill_tree(p)

    def raise_if_cancelled(self) -> None:
        if self._event.is_set():
            raise ScanCancelled()

    def register(self, proc: subprocess.Popen) -> None:
        with self._lock:
            self._procs.append(proc)
        if self._event.is_set():  # cancelled while starting
            kill_tree(proc)

    def unregister(self, proc: subprocess.Popen) -> None:
        with self._lock:
            if proc in self._procs:
                self._procs.remove(proc)


@dataclass
class ScanEvent:
    type: str                      # plan|phase_started|progress|log|finding|phase_done|error|cancelled|complete
    phase: str = ""
    tool: str = ""
    pct: Optional[float] = None    # progress inside the current phase, 0-100
    tool_pct: Optional[float] = None  # progress of `tool` itself, 0-100 (per-tool bars)
    overall: float = 0.0           # whole-scan progress, 0-100
    eta_seconds: Optional[float] = None
    elapsed: float = 0.0
    message: str = ""
    data: Optional[dict] = None    # finding dict, counts, ...
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


class ScanContext:
    """Progress/cancel state for one scan. Safe to call from any thread."""

    def __init__(self, on_event: Optional[Callable[[ScanEvent], None]] = None,
                 cancel: Optional[CancelToken] = None):
        self.on_event = on_event
        self.cancel = cancel or CancelToken()
        self.start = time.time()
        self._lock = threading.Lock()
        self._weights: dict = {}
        self._done = 0.0
        self._phase = ""
        self._phase_pct = 0.0
        self.tool_statuses: dict = {}  # tool -> last tool_status payload (+ phase), stored with the scan

    # --- plan / overall -------------------------------------------------
    def plan(self, phases: List[Tuple[str, float]]) -> None:
        """phases: [(name, weight)]; weights are relative."""
        total = sum(w for _, w in phases) or 1.0
        self._weights = {n: w / total * 100 for n, w in phases}

    def _overall(self) -> float:
        cur = self._weights.get(self._phase, 0.0) * self._phase_pct / 100
        return min(100.0, self._done + cur)

    def emit(self, type: str, **kw) -> ScanEvent:
        with self._lock:
            overall = 100.0 if type == "complete" else self._overall()
            elapsed = time.time() - self.start
            eta = elapsed * (100 - overall) / overall if 3 < overall < 100 else None
            ev = ScanEvent(type=type, phase=kw.pop("phase", self._phase), overall=round(overall, 1),
                           eta_seconds=round(eta) if eta is not None else None,
                           elapsed=round(elapsed, 1), **kw)
            if type == "tool_status" and ev.data and ev.data.get("tool"):
                self.tool_statuses[ev.data["tool"]] = {**ev.data, "phase": ev.phase}
        if self.on_event:
            try:
                self.on_event(ev)
            except Exception:
                pass  # a broken listener must never break the scan
        return ev

    # --- convenience ----------------------------------------------------
    def start_phase(self, name: str, message: str = "") -> None:
        self.cancel.raise_if_cancelled()
        with self._lock:
            self._phase, self._phase_pct = name, 0.0
        self.emit("phase_started", message=message or name)

    def progress(self, pct: float, message: str = "", tool: str = "",
                 tool_pct: Optional[float] = None) -> None:
        """pct = progress inside the current phase (0-100). Also a cancel checkpoint."""
        with self._lock:
            self._phase_pct = max(self._phase_pct, min(100.0, float(pct)))
        self.emit("progress", pct=round(self._phase_pct, 1), message=message, tool=tool,
                  tool_pct=None if tool_pct is None else round(min(100.0, float(tool_pct)), 1))
        self.cancel.raise_if_cancelled()

    def scope(self, lo: float, hi: float, tool: str = "") -> "ScopedContext":
        """View whose progress 0-100 maps to lo-hi of the current phase (one tool's share)."""
        return ScopedContext(self, lo, hi, tool)

    def end_phase(self, count: int = 0) -> None:
        with self._lock:
            self._done += self._weights.get(self._phase, 0.0)
            self._phase_pct = 0.0
            phase, self._phase = self._phase, ""
        self.emit("phase_done", phase=phase, pct=100.0, data={"findings": count})

    def log(self, message: str, tool: str = "") -> None:
        self.emit("log", message=message, tool=tool)


class ScopedContext:
    """A tool's slice of the phase bar. Same interface the scanners use: cancel, progress, log, emit."""

    def __init__(self, parent: ScanContext, lo: float, hi: float, tool: str = ""):
        self.parent, self.lo, self.hi, self.tool = parent, lo, hi, tool
        self.cancel = parent.cancel

    def progress(self, pct: float, message: str = "", tool: str = "", tool_pct: Optional[float] = None) -> None:
        pct = max(0.0, min(100.0, float(pct)))
        self.parent.progress(self.lo + (self.hi - self.lo) * pct / 100, message, tool or self.tool,
                             tool_pct=pct if tool_pct is None else tool_pct)

    def log(self, message: str, tool: str = "") -> None:
        self.parent.log(message, tool or self.tool)

    def emit(self, type: str, **kw) -> ScanEvent:
        kw.setdefault("tool", self.tool)
        return self.parent.emit(type, **kw)

    def scope(self, lo: float, hi: float, tool: str = "") -> "ScopedContext":
        span = self.hi - self.lo
        return ScopedContext(self.parent, self.lo + span * lo / 100, self.lo + span * hi / 100, tool or self.tool)


def tool_status(ctx, tool: str, status: str, findings: int = 0, detail: str = "") -> None:
    """One tool's outcome, same shape as the adapters': ok | failed | timeout | missing | skipped.
    Built-in scanners call it so a missing or broken tool never looks like a clean result. No ctx: no-op."""
    if ctx is None:
        return
    ctx.emit("tool_status", tool=tool, message=status,
             data={"tool": tool, "status": status, "findings": findings, "detail": str(detail)[:300]})


def child_env() -> dict:
    """Environment for every tool process. The scanned folder is untrusted, and several tools (Semgrep, Gitleaks)
    run git inside it: these values win over the folder's own .git/config, which could otherwise name a program
    for git to run. shortcut: closes the known git settings (plus --no-textconv in the Gitleaks command), not every
    possible one; scan a copy without its .git folder when the source is not trusted at all."""
    env = dict(os.environ)
    pairs = (("core.fsmonitor", "false"), ("log.showSignature", "false"), ("safe.bareRepository", "explicit"))
    env["GIT_CONFIG_COUNT"] = str(len(pairs))
    for i, (key, value) in enumerate(pairs):
        env[f"GIT_CONFIG_KEY_{i}"], env[f"GIT_CONFIG_VALUE_{i}"] = key, value
    env["NoDefaultCurrentDirectoryInExePath"] = "1"   # cmd.exe wrappers (npm.cmd) must not run a program from the working folder
    return env


def run_cmd(cmd: List[str], ctx: Optional[ScanContext] = None,
            timeout: float = 600, cwd: Optional[str] = None, env: Optional[dict] = None,
            watch: Optional[Callable[[], bool]] = None) -> subprocess.CompletedProcess:
    """subprocess.run replacement that honours cancel (kills the process tree) and timeout. `watch` is polled about
    twice a second; when it returns true the process tree is killed and WatchStopped is raised."""
    token = ctx.cancel if ctx else None
    if token:
        token.raise_if_cancelled()
    # a windowed app (the packaged build) would otherwise pop a console window for every tool it starts
    kw = {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW} if os.name == "nt" \
        else {"start_new_session": True}
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            stdin=subprocess.DEVNULL, text=True, encoding="utf-8",
                            errors="replace", cwd=cwd, env=env or child_env(), **kw)
    if token:
        token.register(proc)
    deadline = time.time() + timeout
    try:
        while True:
            try:
                out, err = proc.communicate(timeout=0.5)
                break
            except subprocess.TimeoutExpired:
                if token and token.cancelled:
                    kill_tree(proc)
                    proc.communicate()
                    raise ScanCancelled()
                if watch and watch():
                    kill_tree(proc)
                    proc.communicate()
                    raise WatchStopped()
                if time.time() > deadline:
                    kill_tree(proc)
                    proc.communicate()
                    raise
    finally:
        if token:
            token.unregister(proc)
    if token:
        token.raise_if_cancelled()  # killed by cancel() between polls
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


async def _tick(ctx, tool: str, timeout: float) -> None:
    """Most tools print no usable progress, so `tool`'s bar shows an estimate that rises while its process runs and
    never reaches 100 (only the tool's own end does). shortcut: time-based curve, not the tool's own progress."""
    tau = max(10.0, min(timeout / 3, 180.0))
    start = time.monotonic()
    try:
        while True:
            await asyncio.sleep(2)
            elapsed = time.monotonic() - start
            pct = 90 * (1 - math.exp(-elapsed / tau))
            ctx.progress(pct, f"{tool}: running ({int(elapsed)} s)", tool=tool, tool_pct=pct)
    except ScanCancelled:
        pass        # run_cmd sees the cancel and raises it where it is awaited


@contextlib.asynccontextmanager
async def ticking(ctx, tool: str, timeout: float = 600):
    """`async with ticking(ctx, "nmap", 300): await arun_cmd(...)` moves nmap's progress bar while the block runs."""
    ticker = asyncio.create_task(_tick(ctx, tool, timeout)) if ctx else None
    try:
        yield
    finally:
        if ticker:
            ticker.cancel()


async def arun_cmd(cmd: List[str], ctx: Optional[ScanContext] = None,
                   timeout: float = 600, cwd: Optional[str] = None, env: Optional[dict] = None) -> subprocess.CompletedProcess:
    return await asyncio.to_thread(run_cmd, cmd, ctx, timeout, cwd, env)
