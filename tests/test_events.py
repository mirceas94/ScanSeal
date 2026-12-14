"""Event bus, progress maths, cancel, and the orchestrator driving fake scanners and adapters. No real tool runs."""
import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scanners.orchestrator as orch
from scanners.data_types import Finding, Severity
from scanners.events import CancelToken, ScanCancelled, ScanContext, ScopedContext, run_cmd
from scanners.history import ScanHistory
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.scan_config import ScanConfig

PY = sys.executable

# ---- phase weights and overall progress ----------------------------------------------------------------------
events = []
ctx = ScanContext(on_event=events.append)
ctx.plan([("a", 1), ("b", 3)])                      # weights are relative: 25% and 75%
ctx.start_phase("a")
ctx.progress(50)
assert events[-1].overall == 12.5 and events[-1].pct == 50.0
ctx.progress(20)                                    # progress never goes backwards
assert events[-1].pct == 50.0
ctx.end_phase(2)
assert events[-1].type == "phase_done" and events[-1].data == {"findings": 2} and events[-1].overall == 25.0
ctx.start_phase("b")
ctx.progress(100)
assert events[-1].overall == 100.0
assert ctx.emit("complete").overall == 100.0        # complete always reads 100
assert all(e.eta_seconds is None for e in events if e.overall <= 3)   # no ETA before there is something to extrapolate

# a scope maps a tool's 0-100 onto its slice of the phase, and reports the tool's own percentage
ev2 = []
c2 = ScanContext(on_event=ev2.append)
c2.plan([("p", 1)])
c2.start_phase("p")
sc = c2.scope(40, 80, "nuclei")
sc.progress(50)
assert ev2[-1].pct == 60.0 and ev2[-1].tool == "nuclei" and ev2[-1].tool_pct == 50.0
inner = sc.scope(0, 50, "sub")                      # scopes nest
inner.progress(100)
assert ev2[-1].pct == 60.0
sc.emit("tool_status", data={"tool": "nuclei", "status": "ok", "findings": 1, "detail": ""}, message="ok")
assert c2.tool_statuses["nuclei"]["status"] == "ok" and c2.tool_statuses["nuclei"]["phase"] == "p"

# a broken listener never breaks the scan
bad = ScanContext(on_event=lambda e: 1 / 0)
bad.log("still works")

# ---- cancel ----------------------------------------------------------------------------------------------------
tok = CancelToken()
tok.cancel()
try:
    ScanContext(cancel=tok).start_phase("x")
    raise AssertionError("a cancelled scan started a phase")
except ScanCancelled:
    pass
assert not isinstance(ScanCancelled(), Exception)  # BaseException: a broad `except Exception` cannot swallow it

# cancelling kills the registered child process tree, and run_cmd raises ScanCancelled
tok = CancelToken()
t0 = time.time()
threading.Timer(1.0, tok.cancel).start()
try:
    run_cmd([PY, "-c", "import time; time.sleep(60)"], ScanContext(cancel=tok), timeout=120)
    raise AssertionError("cancel did not stop the command")
except ScanCancelled:
    assert time.time() - t0 < 15
# a cancel that arrives while the process is being registered still kills it
tok = CancelToken()
tok.cancel()
p = subprocess.Popen([PY, "-c", "import time; time.sleep(60)"])
tok.register(p)
p.wait(15)
assert p.returncode is not None
# the timeout kills the process and raises
try:
    run_cmd([PY, "-c", "import time; time.sleep(60)"], None, timeout=1)
    raise AssertionError("no timeout")
except subprocess.TimeoutExpired:
    pass
assert run_cmd([PY, "-c", "print('hi')"]).stdout.strip() == "hi"


# ---- orchestrator with fake scanners and adapters ------------------------------------------------------------
def f(i, title=None, file="a.py", line=1):
    return Finding(id=i, severity=Severity.HIGH, title=title or f"issue {i}", file_path=file, line_number=line, scanner_name="fake", rule_id=i)


class FakeScanner:
    def __init__(self, found, cancel_token=None, boom=False):
        self.found, self.cancel_token, self.boom, self.ctx = found, cancel_token, boom, None

    async def scan(self, target):
        if self.boom:
            raise RuntimeError("built-in crashed")
        if self.ctx:
            self.ctx.progress(100)
        if self.cancel_token:
            self.cancel_token.cancel()
            self.ctx.progress(100)                  # the next checkpoint raises ScanCancelled
        return self.found


class FakeAdapter:
    def __init__(self, name, found=(), boom=False):
        self.name, self.found, self.boom, self.weight, self.ctx = name, list(found), boom, 1.0, None

    async def run(self, target):
        if self.boom:
            raise RuntimeError("adapter exploded")
        self.ctx.emit("tool_status", message="ok", data={"tool": self.name, "status": "ok", "findings": len(self.found), "detail": ""})
        return self.found


def run_scan(src, db, out, scanners, adapters, token=None):
    o = SecurityAgentOrchestrator(config=ScanConfig(source_path=str(src), profile="quick", phases={"dependency": False}),
                                  output_dir=out, history_db=db)
    o.scanners.update(scanners)
    ev = []
    c = ScanContext(on_event=ev.append, cancel=token)
    with mock.patch.object(orch, "adapters_for", lambda phase, cfg: adapters.get(phase, [])), \
            mock.patch.object(orch.tool_registry, "clear_cache"):
        found = asyncio.run(o.run_full_scan(c))
    return o, ev, found


with tempfile.TemporaryDirectory() as d:
    d = Path(d)
    src = d / "src"
    src.mkdir()
    db, out = d / "h.db", d / "out"

    # a normal scan: plan first, phase events in order, findings from the scanner and the adapter merged, stored as complete
    o, ev, found = run_scan(src, db, out, {"sast": FakeScanner([f("r1")])}, {"sast": [FakeAdapter("bandit", [f("r2", file="b.py")])]})
    types = [e.type for e in ev]
    assert types.index("plan") < types.index("phase_started") < types.index("phase_done") < types.index("complete")
    assert [p["key"] for p in next(e for e in ev if e.type == "plan").data["phases"]] == ["sast"]
    assert len(found) == 2 and ev[-1].type == "complete" and ev[-1].overall == 100.0
    assert ScanHistory(db).get_scan(o.scan_id)["status"] == "complete"

    # a crashing built-in scanner is reported as failed, not as a clean phase, and the adapter still runs
    o, ev, found = run_scan(src, db, out, {"sast": FakeScanner([], boom=True)}, {"sast": [FakeAdapter("bandit", [f("r3", file="c.py")])]})
    st = [(e.data["tool"], e.data["status"]) for e in ev if e.type == "tool_status"]
    assert ("sast", "failed") in st and ("bandit", "ok") in st and len(found) == 1
    assert any(e.type == "error" for e in ev) and ev[-1].type == "complete"

    # a crashing adapter is reported as failed and does not stop the next one
    o, ev, found = run_scan(src, db, out, {"sast": FakeScanner([])},
                            {"sast": [FakeAdapter("checkov", boom=True), FakeAdapter("hadolint", [f("r4", file="d.py")])]})
    st = {e.data["tool"]: e.data["status"] for e in ev if e.type == "tool_status"}
    assert st["checkov"] == "failed" and st["hadolint"] == "ok" and len(found) == 1

    # cancel in the middle: findings so far are kept, history says cancelled, and no "complete" is sent
    tok = CancelToken()
    o, ev, found = run_scan(src, db, out, {"sast": FakeScanner([f("r5", file="e.py")], cancel_token=tok)},
                            {"sast": [FakeAdapter("bandit", [f("r6", file="f.py")])]}, token=tok)
    assert o.cancelled and ev[-1].type == "cancelled" and "complete" not in [e.type for e in ev]
    assert ScanHistory(db).get_scan(o.scan_id)["status"] == "cancelled"

# a built-in tool (no adapter) gets a rising bar while its command runs; a cancel mid-run stops the ticker quietly
from scanners.events import ticking
tick_ev, tick_ctx = [], None
tick_ctx = ScanContext(on_event=tick_ev.append)
tick_ctx.plan([("network", 1)])
tick_ctx.start_phase("network")


async def _two_ticks():
    async with ticking(tick_ctx, "nmap", 300):
        await asyncio.sleep(4.5)
asyncio.run(_two_ticks())
pcts = [e.tool_pct for e in tick_ev if e.type == "progress" and e.tool == "nmap"]
assert len(pcts) >= 2 and pcts == sorted(pcts) and 0 < pcts[-1] < 90, pcts
tick_ctx.cancel.cancel()
asyncio.run(_two_ticks())     # ticker hits the cancel checkpoint: must not raise out of the block

assert ScopedContext  # exported for the scanners

# 10. Adapter command log formatter scrubs secrets, auth headers, local binary paths, and temp workdirs
from tools.adapters.base import format_cmd_for_log

wd = r"C:\Temp\sa-nuclei-xyz123"
formatted = format_cmd_for_log(
    [r"C:\App\bin\nuclei\nuclei.exe", "-u", "https://user:pw123@example.com", "-H", "Authorization: Bearer supersecret",
     "-config", wd + r"\nuclei-auth.yaml", "-o", wd + r"\nuclei.jsonl"],
    workdir=wd,
    secrets=["supersecret"],
)
assert formatted.startswith("nuclei.exe "), formatted
assert r"C:\App" not in formatted and r"C:\Temp" not in formatted, formatted
assert "supersecret" not in formatted and "pw123" not in formatted, formatted
assert "<workdir>" in formatted and "-H ***" in formatted, formatted

print("events: ok")
