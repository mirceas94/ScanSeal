"""6.4 review fixes in the API and job manager."""
import asyncio
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

import backend.jobs as jobs
from backend.server import create_app
from scanners.events import ScanEvent
from scanners.history import ScanHistory
from scanners.scan_config import AuthConfig, ScanConfig

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
tmp = tempfile.mkdtemp()
db = os.path.join(tmp, "h.db")
src = os.path.join(tmp, "src")
os.makedirs(src)


class Boom:
    def __init__(self, **kw):
        raise PermissionError("output folder is read-only")


class Slow:
    gate = None

    def __init__(self, config=None, output_dir=None, history_db=None):
        self.history_db, self.scan_id, self.cancelled = history_db, None, False

    def _tool_statuses(self, ctx):
        return []

    async def run_full_scan(self, ctx):
        self.scan_id = ScanHistory(self.history_db).start_scan("", src, "quick")
        ctx.emit("error", message="login failed for password hunter2secret")
        ctx.emit("tool_status", tool="x", data={"tool": "x", "status": "failed", "detail": "echo hunter2secret"})
        while not ctx.cancel.cancelled:
            await asyncio.sleep(0.05)
        self.cancelled = True


# 1. an orchestrator that cannot be built leaves no job 'running'
m = jobs.JobManager(history_db=db)
jobs.SecurityAgentOrchestrator = Boom
try:
    m.start(ScanConfig(source_path=src))
    raise SystemExit("FAIL: expected the error")
except PermissionError:
    pass
assert m.running() is None and not m.jobs, "a failed start must not block later scans"

# 2. live events are scrubbed of the scan's secrets; DELETE refuses the live row; a dead 'running' row reads failed
jobs.SecurityAgentOrchestrator = Slow
app = create_app(TOKEN, history_db=db, jobs=m)
c = TestClient(app, base_url="http://127.0.0.1:8731")
job = m.start(ScanConfig(source_path=src, target_url="", auth=AuthConfig(password="hunter2secret")))
for _ in range(100):
    if m.live_scan_id():
        break
    time.sleep(0.05)
live = m.live_scan_id()
assert live is not None
time.sleep(0.2)
text = repr(job.since(0))
assert "hunter2secret" not in text and "***" in text, text
assert c.delete(f"/api/history/{live}", headers=AUTH).status_code == 409
dead = ScanHistory(db).start_scan("", src, "quick")        # a row left 'running' by a process that died
rows = {r["id"]: r["status"] for r in c.get("/api/history", headers=AUTH).json()}
assert rows[live] == "running" and rows[dead] == "failed", rows
assert c.get(f"/api/history/{dead}", headers=AUTH).json()["status"] == "failed"
assert c.delete(f"/api/history/{dead}", headers=AUTH).status_code == 204
job.cancel.cancel()
for _ in range(100):
    if job.state != "running":
        break
    time.sleep(0.05)
assert job.state == "cancelled"

# 3. chunked bodies are refused (the size cap needs a Content-Length)
r = c.post("/api/scans", headers={**AUTH, "Transfer-Encoding": "chunked"}, content=iter([b"{}"]))
assert r.status_code == 411, r.status_code

# 4. finished jobs are pruned: only the last KEEP_JOBS stay in memory
for i in range(jobs.KEEP_JOBS + 3):
    j = jobs.Job(f"old{i}")
    j.state = "complete"
    m.jobs[j.id] = j
job2 = m.start(ScanConfig(source_path=src))
assert sum(1 for j in m.jobs.values() if j.state != "running") <= jobs.KEEP_JOBS - 1 + 1, len(m.jobs)
job2.cancel.cancel()
print("all ok")
