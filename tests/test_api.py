"""Local API: token + host/origin guard, validation without echo, scan lifecycle, WebSocket replay, history, reports."""
import asyncio
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import backend.jobs as jobs
from backend.server import create_app
from scanners.history import ScanHistory
from scanners.orchestrator import SecurityAgentOrchestrator

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
SECRET = "hunter2-very-secret"


class FakeOrch:
    mode = "ok"
    delay = 0.0

    def __init__(self, config=None, output_dir=None, history_db=None):
        self.config, self.scan_id, self.cancelled, self.history_db = config, 7, False, history_db

    _tool_statuses = SecurityAgentOrchestrator._tool_statuses  # the failed path stores them with the real helper

    async def run_full_scan(self, ctx):
        if FakeOrch.delay:
            await asyncio.sleep(FakeOrch.delay)
        ctx.emit("phase_started", phase="sast", message="SAST")
        ctx.emit("finding", data={"id": "SA-1", "severity": "High"})
        ctx.emit("finding", data={"id": "SA-2", "severity": "Low"})
        ctx.emit("tool_status", tool="semgrep", data={"tool": "semgrep", "status": "ok", "findings": 2})
        if FakeOrch.mode == "crash":
            self.scan_id = ScanHistory(self.history_db).start_scan("", "x", "quick")
            raise RuntimeError(f"boom {SECRET}")
        if FakeOrch.mode == "wait":
            for _ in range(100):
                if ctx.cancel.cancelled:
                    self.cancelled = True
                    ctx.emit("cancelled", message="Cancelled")
                    return
                await asyncio.sleep(0.05)
        ctx.emit("complete", message="done")


jobs.SecurityAgentOrchestrator = FakeOrch
tmp = tempfile.mkdtemp()
src = os.path.join(tmp, "src")
os.makedirs(src)
db = os.path.join(tmp, "h.db")
app = create_app(TOKEN, history_db=db)
c = TestClient(app, base_url="http://127.0.0.1:8731")


def wait_final(job_id, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        s = c.get(f"/api/scans/{job_id}", headers=AUTH).json()
        if s["state"] != "running":
            return s
        time.sleep(0.05)
    raise AssertionError("scan did not finish")


WSH = {"host": "127.0.0.1:8731"}     # TestClient sends Host: testserver on WebSockets whatever base_url says


def ws_events(job_id, since=0, token=TOKEN):
    out = []
    with c.websocket_connect(f"/api/scans/{job_id}/stream?since={since}", headers=WSH) as ws:
        ws.send_text(json.dumps({"token": token}))
        while True:
            ev = ws.receive_json()
            out.append(ev)
            if ev["type"] == "end":
                return out


# --- guard -----------------------------------------------------------------
assert c.get("/api/profiles").status_code == 401
assert c.get("/api/profiles", headers={"Authorization": "Bearer wrong"}).status_code == 401
assert c.get("/api/profiles", headers={"Authorization": f"Basic {TOKEN}"}).status_code == 401
r = c.get("/api/profiles", headers=AUTH)
assert r.status_code == 200 and {p["id"] for p in r.json()} == {"quick", "standard", "deep"}
assert next(p for p in r.json() if p["id"] == "quick")["active"] is False
assert c.get("/api/profiles", headers={**AUTH, "Host": "evil.example"}).status_code == 403
assert c.get("/api/profiles", headers={**AUTH, "Host": "127.0.0.1.evil.example:80"}).status_code == 403
assert c.get("/api/profiles", headers={**AUTH, "Origin": "https://evil.example"}).status_code == 403
ok = c.get("/api/profiles", headers={**AUTH, "Origin": "http://localhost:5173"})
assert ok.status_code == 200 and "access-control-allow-origin" not in ok.headers
assert c.get("/api/profiles", headers={**AUTH, "Host": "[::1]:8731"}).status_code == 200
assert c.post("/api/scans", headers={**AUTH, "content-length": "999999"}, content=b"{}").status_code == 413
assert c.get("/api/profiles", headers={**AUTH, "content-length": "abc"}).status_code in (400, 422)
try:
    create_app("short")
    raise AssertionError("short token accepted")
except ValueError:
    pass
extra = TestClient(create_app(TOKEN, history_db=db, allowed_origins=["app://ui"]), base_url="http://127.0.0.1:1")
assert extra.get("/api/profiles", headers={**AUTH, "Origin": "app://ui"}).status_code == 200

# --- validation: errors never echo the input ----------------------------------
r = c.post("/api/scans", headers=AUTH, json={"source_path": src, "phases": "x",
                                              "auth": {"password": SECRET, "header": f"Authorization: Bearer {SECRET}"}})
assert r.status_code == 422 and SECRET not in r.text, r.text
r = c.post("/api/scans", headers=AUTH, json={"bogus": 1})
assert r.status_code == 422 and "bogus" in r.text
r = c.post("/api/scans", headers=AUTH, json={"source_path": src, "auth": {"password": SECRET, "surprise": SECRET}})
assert r.status_code == 422 and SECRET not in r.text
r = c.post("/api/scans", headers=AUTH, json={})                                                # nothing to scan
assert r.status_code == 422 and "Nothing to scan" in r.json()["detail"]
assert c.post("/api/scans", headers=AUTH, json={"source_path": src, "profile": "nope"}).status_code == 422
r = c.post("/api/scans", headers=AUTH, json={"target_url": "http://example.com", "profile": "standard"})
assert r.status_code == 422 and "Confirm you own it" in r.json()["detail"]                  # consent gate applies
assert c.post("/api/scans", headers=AUTH, json={"target_url": "file:///etc/passwd"}).status_code == 422
r = c.post("/api/scans", headers=AUTH, json={"source_path": src, "auth": {"header": f"X-Key: {SECRET}"}})
assert r.status_code == 422 and SECRET not in r.text                                          # auth needs a web target

for bad_url in (f"http://user:{SECRET}@127.0.0.1:99999", f"http://user:{SECRET}@127.0.0.1:1"):
    r = c.post("/api/scans", headers=AUTH, json={"target_url": bad_url, "profile": "quick"})
    assert r.status_code == 422 and SECRET not in r.text, r.text                                # URL credentials never come back
r = c.post("/api/scans", headers=AUTH, json={"target_url": "http://127.0.0.1:1", "profile": "quick",
                                              "auth": {"header": f"Bad Header Name {SECRET}"}})
assert r.status_code == 422 and SECRET not in r.text
r = c.post("/api/scans", headers=AUTH, json={"target_url": "http://127.0.0.1:1", "profile": "quick",
                                              "auth": {"login_url": "http://127.0.0.1:1/login", "username": "u",
                                                       "password": SECRET, "username_field": f"bad field {SECRET}"}})
assert r.status_code == 422 and SECRET not in r.text, r.text
from backend.jobs import scrub
assert scrub(f"bad http://a:{SECRET}@h/x and {SECRET}", [SECRET]) == "bad http://***@h/x and ***"

# --- lifecycle: complete -----------------------------------------------------
FakeOrch.mode = "ok"
r = c.post("/api/scans", headers=AUTH, json={"source_path": src, "profile": "quick"})
assert r.status_code == 202, r.text
jid = r.json()["id"]
s = wait_final(jid)
assert s["state"] == "complete" and s["findings"] == 2 and s["counts"] == {"High": 1, "Low": 1}, s
assert s["history_id"] == 7 and s["tools"][0]["tool"] == "semgrep" and s["overall"] == 100.0
evs = ws_events(jid)
assert [e["type"] for e in evs] == ["phase_started", "finding", "finding", "tool_status", "complete", "end"], evs
assert evs[-1]["state"] == "complete" and evs[-1]["history_id"] == 7
assert [e["type"] for e in ws_events(jid, since=3)] == ["tool_status", "complete", "end"]       # resume from index
assert c.get("/api/scans/current", headers=AUTH).json() is None
assert c.get("/api/scans/nope", headers=AUTH).status_code == 404
assert c.post("/api/scans/nope/cancel", headers=AUTH).status_code == 404

try:
    with c.websocket_connect(f"/api/scans/{jid}/stream", headers={"host": "evil.example"}) as ws:
        ws.receive_json()
    raise AssertionError("bad host accepted")
except WebSocketDisconnect as e:
    assert e.code == 4403

FakeOrch.delay = 0.4                                                                            # stream opens while it runs
jid = c.post("/api/scans", headers=AUTH, json={"source_path": src}).json()["id"]
evs = ws_events(jid)
assert evs[-2]["type"] == "complete" and evs[-1] == {"type": "end", "state": "complete", "history_id": 7}, evs[-3:]
FakeOrch.delay = 0.0

# --- websocket guard ------------------------------------------------------------
for kw, label in (({"token": "wrong"}, "bad token"), ({}, "no token")):
    try:
        with c.websocket_connect(f"/api/scans/{jid}/stream", headers=WSH) as ws:
            ws.send_text(json.dumps(kw))
            ws.receive_json()
        raise AssertionError(f"{label}: stream opened")
    except WebSocketDisconnect as e:
        assert e.code == 4401, (label, e.code)
try:
    with c.websocket_connect(f"/api/scans/{jid}/stream", headers={**WSH, "origin": "https://evil.example"}) as ws:
        ws.receive_json()
    raise AssertionError("bad origin accepted")
except WebSocketDisconnect as e:
    assert e.code == 4403

# --- lifecycle: busy + cancel ---------------------------------------------------------
FakeOrch.mode = "wait"
jid = c.post("/api/scans", headers=AUTH, json={"source_path": src}).json()["id"]
assert c.get("/api/scans/current", headers=AUTH).json()["id"] == jid
assert c.post("/api/scans", headers=AUTH, json={"source_path": src}).status_code == 409
assert c.post(f"/api/scans/{jid}/cancel", headers=AUTH).status_code == 200
s = wait_final(jid)
assert s["state"] == "cancelled" and s["overall"] < 100, s
assert ws_events(jid)[-2]["type"] == "cancelled"
assert c.post(f"/api/scans/{jid}/cancel", headers=AUTH).json()["state"] == "cancelled"           # idempotent

# --- lifecycle: crash ends as failed, never stuck running ---------------------------------
FakeOrch.mode, FakeOrch.delay = "crash", 0.4
jid = c.post("/api/scans", headers=AUTH, json={"target_url": "http://127.0.0.1:1", "profile": "quick",
                                                "auth": {"header": f"X-Key: {SECRET}"}}).json()["id"]
evs = ws_events(jid)                                                                           # opened while it still runs
assert evs[-2]["type"] == "failed" and evs[-1]["state"] == "failed" and evs[-1]["history_id"] is not None, evs[-3:]
s = wait_final(jid)
assert s["state"] == "failed" and "boom" in s["error"], s
assert SECRET not in json.dumps(s) and SECRET not in json.dumps(evs)                           # the exception text is scrubbed
FakeOrch.delay = 0.0
row = ScanHistory(db).get_scan(s["history_id"])
assert row["status"] == "failed" and row["tools"][0]["tool"] == "semgrep", row                 # closed, with tool status
FakeOrch.mode = "ok"
r = c.post("/api/scans", headers=AUTH, json={"source_path": src})                              # the slot is free again
assert r.status_code == 202
wait_final(r.json()["id"])

# --- history + diff + reports -----------------------------------------------------------------
h = ScanHistory(db)
F1 = {"id": "SA-1", "severity": "High", "title": "XSS <script>alert(1)</script>", "description": "d", "location": "/q",
      "scanner_name": "zap", "rule_id": "r1", "evidence": "secret-evidence"}
F2 = {"id": "SA-2", "severity": "Low", "title": "Banner", "description": "d", "location": "/", "scanner_name": "httpx"}
a = h.start_scan("http://127.0.0.1:1", "", "quick")
h.finish_scan(a, [F1, F2])
b = h.start_scan("http://127.0.0.1:1", "", "quick")
h.finish_scan(b, [F1, {**F2, "id": "SA-3", "title": "New"}])
assert {r["id"] for r in c.get("/api/history", headers=AUTH).json()} >= {a, b}
assert c.get("/api/history?limit=0", headers=AUTH).status_code == 422
g = c.get(f"/api/history/{b}", headers=AUTH).json()
assert g["total"] == 2 and len(g["findings"]) == 2
d = c.get(f"/api/history/{b}/diff", headers=AUTH).json()                                     # defaults to the previous scan
assert [f["id"] for f in d["new_findings"]] == ["SA-3"] and [f["id"] for f in d["fixed"]] == ["SA-2"]
assert c.get(f"/api/history/{b}/diff?against={a}", headers=AUTH).json()["old"] == a
assert c.get(f"/api/history/{a}/diff", headers=AUTH).status_code == 404                       # nothing earlier
assert c.get("/api/history/99999", headers=AUTH).status_code == 404
html = c.get(f"/api/history/{b}/report.html", headers=AUTH)
assert html.status_code == 200 and "<script>alert(1)" not in html.text and "&lt;script&gt;" in html.text
assert "default-src 'none'" in html.headers["content-security-policy"]
js = c.get(f"/api/history/{b}/report.json", headers=AUTH)
assert {f["id"] for f in json.loads(js.text)["findings"]} == {"SA-1", "SA-3"} and "attachment" in js.headers["content-disposition"]
sarif = c.get(f"/api/history/{b}/report.sarif", headers=AUTH)
assert json.loads(sarif.text)["version"] == "2.1.0" and "secret-evidence" not in sarif.text
assert c.get(f"/api/history/{b}/report.sbom", headers=AUTH).status_code == 422                 # no source folder
assert c.get(f"/api/history/{b}/report.docx", headers=AUTH).status_code == 404
assert c.get("/api/history/99999/report.html", headers=AUTH).status_code == 404
assert c.delete(f"/api/history/{a}", headers=AUTH).status_code == 204
assert c.get(f"/api/history/{a}", headers=AUTH).status_code == 404

# --- tools ------------------------------------------------------------------------------------------------
import tools.registry as reg
reg.health_check = lambda tier=None: [{"name": n, "wired": w, "installed": False, "tier": tier or "any"}
                                       for n, w in (("trivy", True), ("sqlmap", True), ("nuclei", True), ("zap", True),
                                                    ("grype", True), ("dalfox", True), ("feroxbuster", True), ("syft", False))]
rows = {r["name"]: r for r in c.get("/api/tools?tier=core", headers=AUTH).json()}
assert rows["trivy"]["tier"] == "core" and rows["trivy"]["in_scan"] and not rows["trivy"]["switchable"]   # built in: always on
assert rows["sqlmap"]["switchable"] and rows["sqlmap"]["opt_in"]                                         # explicit opt-in
assert rows["nuclei"]["switchable"] and not rows["nuclei"]["opt_in"] and rows["zap"]["switchable"]
assert not rows["syft"]["in_scan"] and not rows["syft"]["switchable"]
assert rows["zap"]["defaults"] == {"quick": True, "standard": True, "deep": True}                         # ZAP runs everywhere
assert rows["nuclei"]["defaults"] == {"quick": False, "standard": True, "deep": True}                    # active tools: Standard+
assert rows["grype"]["defaults"] == {"quick": False, "standard": True, "deep": True}                     # second-engine passive: Standard+
assert rows["dalfox"]["defaults"] == {"quick": False, "standard": False, "deep": True}                   # deep-only XSS fuzzer
assert rows["feroxbuster"]["defaults"] == {"quick": False, "standard": False, "deep": True}              # deep-only recursive discovery
assert rows["sqlmap"]["defaults"] == {"quick": False, "standard": False, "deep": False}                  # opt-in
assert rows["trivy"]["defaults"]["quick"] is True

# --- no scan starts while a tool is installed, removed, or its database refreshed: it would run a half-written tool
from backend.databases import Refresher
from backend.installer import Installer
from backend.uninstall import Remover
for what, busy in (("installed", "installer"), ("removed", "remover"), ("databases", "refresher")):
    inst, rem, ref = Installer(runner=lambda cmd: None), Remover(), Refresher()
    {"installer": inst, "remover": rem, "refresher": ref}[busy]._state = {"state": "running", "tool": "trivy"}
    cb = TestClient(create_app(TOKEN, history_db=db, installer=inst, remover=rem, refresher=ref), base_url="http://127.0.0.1")
    r = cb.post("/api/scans", headers=AUTH, json={"source_path": src})
    assert r.status_code == 409 and what in r.json()["detail"], (busy, r.status_code, r.text)

# --- an app scan leaves no scan_results.json copy behind: it would outlive the scan when that is deleted from history
from pathlib import Path as _P
class _Orch:
    def __init__(self, out):
        self.output_dir, self.scan_id = out, 7
    async def run_full_scan(self, ctx):
        (self.output_dir / "scan_results.json").write_text("[{\"evidence\": \"secret\"}]")
_out = _P(tempfile.mkdtemp())
_job = jobs.Job("x")
jobs.JobManager._run(_job, _Orch(_out), None)
assert _job.state == "complete" and _job.history_id == 7 and not (_out / "scan_results.json").exists()

print("all ok")
