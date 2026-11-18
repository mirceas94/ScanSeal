"""Built-in scanners report how each tool ended (ok | failed | timeout | missing | skipped), the scan stores it,
and old history databases still open. No real tools run: `which` and the command runner are patched."""
import asyncio
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners import dependency_scanner as dep_mod, network_scanner as net_mod, sast_scanner as sast_mod
from scanners.events import ScanCancelled, ScanContext
from scanners.history import ScanHistory
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.scan_config import ScanConfig


def _ctx():
    events = []
    return ScanContext(on_event=events.append), events


def _statuses(events):
    return [(e.data["tool"], e.data["status"]) for e in events if e.type == "tool_status"]


def _done(rc=0, out="", err=""):
    async def run(cmd, ctx=None, timeout=600, cwd=None):
        return subprocess.CompletedProcess(cmd, rc, out, err)
    return run


def _raise(exc):
    async def run(cmd, ctx=None, timeout=600, cwd=None):
        raise exc
    return run


def _sast(folder, which=None, run=None):
    s = sast_mod.SASTScanner()
    s.ctx, events = _ctx()
    with mock.patch.object(sast_mod, "which", lambda name: which), \
         mock.patch.object(sast_mod, "arun_cmd", run or _done()):
        asyncio.run(s.analyze_code(str(folder)))
    return s.ctx, events


def test_sast_missing_skipped_and_one_status_per_tool():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "a.py").write_text("password = 'hunter22'\n")
        ctx, events = _sast(d, which=None)
        assert sorted(_statuses(events)) == [("gitleaks", "skipped"), ("secrets", "ok"), ("semgrep", "missing")]
        assert ctx.tool_statuses["secrets"]["findings"] == 1
        assert ctx.tool_statuses["semgrep"]["phase"] == ""  # no phase started in this test


def test_semgrep_ok_failed_timeout():
    with tempfile.TemporaryDirectory() as d:
        ok = json.dumps({"results": [{"check_id": "r1", "path": "a.py", "start": {"line": 1},
                                      "extra": {"severity": "ERROR", "message": "bad"}}]})
        _, ev = _sast(d, which="semgrep", run=_done(0, ok))
        assert ("semgrep", "ok") in _statuses(ev)
        bad = json.dumps({"errors": [{"message": "invalid config"}], "results": []})
        ctx, ev = _sast(d, which="semgrep", run=_done(7, bad))
        assert ("semgrep", "failed") in _statuses(ev) and ctx.tool_statuses["semgrep"]["detail"] == "invalid config"
        _, ev = _sast(d, which="semgrep", run=_raise(subprocess.TimeoutExpired("semgrep", 600)))
        assert ("semgrep", "timeout") in _statuses(ev)


def test_gitleaks_in_a_repo():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / ".git").mkdir()
        leak = json.dumps([{"Description": "AWS key", "File": "a.py", "StartLine": 3, "RuleID": "aws"}])
        ctx, ev = _sast(d, which="tool", run=_done(1, leak))  # exit 1 = leaks found, not a failure
        assert ctx.tool_statuses["gitleaks"]["status"] == "ok" and ctx.tool_statuses["gitleaks"]["findings"] == 1
        ctx, _ = _sast(d, which="tool", run=_done(2, "", "fatal: bad flag"))
        assert ctx.tool_statuses["gitleaks"]["status"] == "failed"


def test_cancel_still_propagates():
    with tempfile.TemporaryDirectory() as d:
        try:
            _sast(d, which="semgrep", run=_raise(ScanCancelled()))
        except ScanCancelled:
            return
        raise AssertionError("ScanCancelled was swallowed")


def _deps(folder, trivy_installed, which=None, run=None):
    s = dep_mod.DependencyScanner()
    s.ctx, events = _ctx()
    fake_trivy = mock.MagicMock()
    fake_trivy.return_value.is_installed.return_value = trivy_installed
    with mock.patch.object(dep_mod, "TrivyScanner", fake_trivy), \
         mock.patch.object(dep_mod, "which", lambda name: which), \
         mock.patch.object(dep_mod.DependencyScanner, "_run_command", run or (lambda self, cmd: _done(0, "{}")(cmd))):
        asyncio.run(s.scan(str(folder)))
    return s.ctx, events


def test_trivy_missing_still_runs_the_fallbacks():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "requirements.txt").write_text("flask==0.1\n")
        ctx, ev = _deps(d, trivy_installed=False, which=None)
        st = dict(_statuses(ev))
        assert st["trivy"] == "missing" and st["npm"] == "skipped" and st["pip-audit"] == "missing"
        assert "npm audit" in ctx.tool_statuses["trivy"]["detail"]


def test_npm_audit_findings_exit_is_ok_and_timeout_is_reported():
    with tempfile.TemporaryDirectory() as d:
        (Path(d) / "package.json").write_text("{}")
        _, ev = _deps(d, trivy_installed=False, which="npm",
                      run=lambda self, cmd: _done(1, json.dumps({"vulnerabilities": {}}))(cmd))
        assert ("npm", "ok") in _statuses(ev)

        async def slow(self, cmd):
            raise subprocess.TimeoutExpired("npm", 300)  # what arun_cmd raises
        _, ev = _deps(d, trivy_installed=False, which="npm", run=slow)
        assert ("npm", "timeout") in _statuses(ev)


def test_nmap_missing_and_header_check_failure():
    s = net_mod.NetworkScanner("https://127.0.0.1:9")
    s.ctx, events = _ctx()
    with mock.patch.object(net_mod, "which", lambda name: None):
        asyncio.run(s._scan_with_nmap("https://127.0.0.1:9"))
    import requests
    with mock.patch.object(requests, "get", side_effect=requests.exceptions.SSLError("certificate verify failed")):
        asyncio.run(s.check_security_headers())
    assert _statuses(events) == [("nmap", "missing"), ("headers", "failed")]
    assert "certificate" in s.ctx.tool_statuses["headers"]["detail"]


def test_history_migrates_an_old_database_and_round_trips_tools():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "old.db"
        c = sqlite3.connect(db)  # the schema before tool status was stored
        c.executescript("""CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL NOT NULL, finished REAL,
            target_url TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'running', total INTEGER NOT NULL DEFAULT 0, counts TEXT NOT NULL DEFAULT '{}');
            INSERT INTO scans (started, finished, profile, status) VALUES (1, 2, 'quick', 'complete');""")
        c.commit()
        c.close()
        h = ScanHistory(db)
        ScanHistory(db)  # opening twice must not try to add the column again
        assert h.get_scan(1)["tools"] == [] and h.list_scans()[0]["tools"] == []
        sid = h.start_scan("", "/src", "quick")
        tools = [{"tool": "semgrep", "status": "missing", "findings": 0, "detail": "not installed", "phase": "sast"}]
        h.finish_scan(sid, [], tools=tools)
        assert h.get_scan(sid)["tools"] == tools


def test_orchestrator_stores_scrubbed_statuses():
    with tempfile.TemporaryDirectory() as d:
        o = SecurityAgentOrchestrator(config=ScanConfig(source_path=d, profile="quick"), output_dir=Path(d) / "out",
                                      history_db=Path(d) / "h.db")
        o.config.auth.secrets = lambda: ["s3cret-token"]
        ctx = ScanContext()
        ctx.emit("tool_status", data={"tool": "zap", "status": "failed", "findings": 0,
                                      "detail": "401 for s3cret-token " + "x" * 400})
        [t] = o._tool_statuses(ctx)
        assert "s3cret-token" not in t["detail"] and len(t["detail"]) == 300 and t["detail"].startswith("401 for ***")


def test_a_real_source_scan_stores_its_tool_statuses():
    with tempfile.TemporaryDirectory() as d:
        src, db = Path(d) / "proj", Path(d) / "h.db"
        src.mkdir()
        (src / "app.py").write_text("print('hi')\n")
        o = SecurityAgentOrchestrator(config=ScanConfig(source_path=str(src), profile="quick",
                                                        phases={"dependency": False}),
                                      output_dir=Path(d) / "out", history_db=db)
        asyncio.run(o.run_full_scan())
        tools = {t["tool"]: t for t in ScanHistory(db).get_scan(o.scan_id)["tools"]}
        assert tools["gitleaks"]["status"] == "skipped" and tools["secrets"]["status"] == "ok"
        assert tools["semgrep"]["status"] in ("ok", "missing", "failed", "timeout") and tools["semgrep"]["phase"] == "sast"


def test_a_crashed_builtin_phase_is_stored_as_failed():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        o = SecurityAgentOrchestrator(config=ScanConfig(source_path=d, profile="quick", phases={"dependency": False},
                                                        tools={"bandit": False}),
                                      output_dir=Path(d) / "out", history_db=db)

        async def boom(target=""):
            raise RuntimeError("parser exploded")
        o.scanners["sast"].scan = boom
        asyncio.run(o.run_full_scan())
        tools = {t["tool"]: t for t in ScanHistory(db).get_scan(o.scan_id)["tools"]}
        assert tools["sast"]["status"] == "failed" and "parser exploded" in tools["sast"]["detail"], tools


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("all ok")
