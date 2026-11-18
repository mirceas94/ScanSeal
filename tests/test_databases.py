"""Plan 9.4: database age parsing, stale flag, and the refresh job (fixed commands, one at a time, never during a scan)."""
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend import databases
from backend.databases import DBS, Refresher, parse_grype, parse_trivy
from backend.server import create_app

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}

# real output captured from trivy 0.76.2 and grype 6.1.10
TRIVY = "Version: 0.76.2\nVulnerability DB:\n  Version: 2\n  UpdatedAt: 2026-11-13 00:58:46.183130125 +0000 UTC\n  NextUpdate: 2026-11-14 00:58:46.183129905 +0000 UTC\n"
GRYPE = "Path:      C:\\x\\vulnerability.db\nSchema:    v6.1.10\nBuilt:     2026-11-13T15:40:34Z\nStatus:    valid\n"
assert parse_trivy(TRIVY) == 1794531526, parse_trivy(TRIVY)
assert parse_grype(GRYPE) == 1794584434, parse_grype(GRYPE)
assert parse_trivy("Version: 0.76.2\n") is None and parse_grype("") is None and parse_trivy(None) is None
assert parse_trivy(TRIVY.replace("+0000 UTC", "+0200 CEST")) is None, "a zone we do not know is left unknown, not guessed"

# status: age and stale flag, from the probe output of the installed tools (patched here)
real = (databases.resolve, databases._detect)
databases.resolve = lambda spec: f"/bin/{spec.name}" if spec.name in ("trivy", "grype") else None
databases._detect = lambda spec: ("/bin/trivy", TRIVY)
now = 1794531526 + 8 * 86400                      # trivy db is 8 days old
rows = {r["tool"]: r for r in databases.status(now=now, grype_status=lambda p: GRYPE)}
assert set(rows) == {"trivy", "grype"}, "nuclei is not installed here, so no row"
assert rows["trivy"]["stale"] is True and round(rows["trivy"]["age_days"]) == 8 and rows["trivy"]["warn_days"] == 7
assert rows["grype"]["stale"] is True, "grype built 7.4 days ago, over its 4 day line"
fresh = {r["tool"]: r for r in databases.status(now=1794531526 + 3600, grype_status=lambda p: GRYPE)}
assert fresh["trivy"]["stale"] is False and fresh["grype"]["stale"] is False
unknown = databases.status(now=now, grype_status=lambda p: "")
assert next(r for r in unknown if r["tool"] == "grype")["stale"] is None, "no date: no warning, no claim"

# refresh job
calls, busy = [], [False]
def runner(cmd):
    calls.append(cmd)
    return subprocess.CompletedProcess(cmd, 1 if cmd[0].endswith("grype") else 0, "downloaded\n", "")
c = TestClient(create_app(TOKEN, history_db=Path(tempfile.mkdtemp()) / "h.db",
                          refresher=Refresher(runner=runner, busy=lambda: busy[0])), base_url="http://127.0.0.1")
post = lambda body: c.post("/api/tools/databases/refresh", json=body, headers=AUTH)
assert c.get("/api/tools/databases").status_code == 401 and c.post("/api/tools/databases/refresh", json={"tools": ["trivy"]}).status_code == 401
assert post({"tools": []}).status_code == 422 and post({"tools": ["trivy"], "cmd": "calc"}).status_code == 422
assert post({"tools": ["semgrep"]}).status_code == 404 and post({"tools": ["trivy", "bash"]}).status_code == 404 and calls == []
assert post({"tools": ["nuclei"]}).status_code == 409, "not installed: nothing runs"
busy[0] = True
r = post({"tools": ["trivy"]})
assert r.status_code == 409 and "scan is running" in r.json()["detail"] and calls == []
busy[0] = False
r = post({"tools": ["trivy", "grype", "trivy"]})
assert r.status_code == 202 and [q["tool"] for q in r.json()["queue"]] == ["trivy", "grype"]
for _ in range(100):
    s = c.get("/api/tools/databases/refresh", headers=AUTH).json()
    if s["state"] != "running":
        break
    time.sleep(0.05)
assert s["state"] == "failed" and [(q["tool"], q["state"]) for q in s["queue"]] == [("trivy", "done"), ("grype", "failed")], s
assert calls == [["/bin/trivy", *DBS["trivy"].refresh], ["/bin/grype", *DBS["grype"].refresh]], calls

def boom(cmd):
    raise OSError("gone")
c2 = TestClient(create_app(TOKEN, history_db=Path(tempfile.mkdtemp()) / "h.db", refresher=Refresher(runner=boom)), base_url="http://127.0.0.1")
assert c2.post("/api/tools/databases/refresh", json={"tools": ["trivy"]}, headers=AUTH).status_code == 202
for _ in range(100):
    s = c2.get("/api/tools/databases/refresh", headers=AUTH).json()
    if s["state"] != "running":
        break
    time.sleep(0.05)
assert s["state"] == "failed" and "Could not run" in s["queue"][0]["output"], s
databases.resolve, databases._detect = real

# the installer's one-shot refresh: only installed tools, fixed commands, a crash counts as failed and does not stop the rest
ran = []
databases.resolve = lambda spec: f"/bin/{spec.name}" if spec.name in ("trivy", "grype") else None
res = databases.refresh_installed(lambda cmd: ran.append(cmd) or subprocess.CompletedProcess(cmd, 0, "", ""))
assert res == [("trivy", True), ("grype", True)] and ran == [["/bin/trivy", *DBS["trivy"].refresh], ["/bin/grype", *DBS["grype"].refresh]], (res, ran)


def first_fails(cmd):
    if cmd[0].endswith("trivy"):
        raise OSError("gone")
    return subprocess.CompletedProcess(cmd, 1, "", "offline")


assert databases.refresh_installed(first_fails) == [("trivy", False), ("grype", False)]
databases.resolve = lambda spec: None
assert databases.refresh_installed(first_fails) == [], "nothing installed: nothing to do"
databases.resolve = real[0]

from backend import desktop    # --refresh-databases: exit 0 only when every refresh worked
for results, want in (([("trivy", True)], 0), ([("trivy", True), ("grype", False)], 1), ([], 0)):
    databases_refresh, databases.refresh_installed = databases.refresh_installed, lambda r=results: r
    try:
        assert desktop.main(["--refresh-databases"]) == want, results
    finally:
        databases.refresh_installed = databases_refresh
print("ok")
