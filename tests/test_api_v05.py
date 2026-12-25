"""Wave 2 backend integration for v0.5.0: projects, settings, trends, bulk suppressions,
two-layer path exclusions, effective timeouts and report disclosure."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

import backend.cli as cli_mod
import backend.jobs as jobs
from backend.server import create_app
from backend.settings_store import SettingsStore
from scanners.config_file import RepoConfig, apply_repo_config
from scanners.data_types import Finding, Severity
from scanners.events import ScanContext
from scanners.history import ScanHistory
from scanners.network_scanner import NetworkScanner
from scanners.normalize import FindingNormalizer
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.report_html import render_html
from scanners.scan_config import ScanConfig
from tools.adapters import ToolAdapter
from tools.adapters.dalfox import DalfoxAdapter
from tools.adapters.feroxbuster import FeroxbusterAdapter
from tools.adapters.ffuf import FfufAdapter
from tools.adapters.katana import KatanaAdapter
from tools.adapters.nuclei import NucleiAdapter

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}


def _client(db, settings_path):
    return TestClient(create_app(TOKEN, history_db=db, settings_store=SettingsStore(settings_path)),
                      base_url="http://127.0.0.1")


def _wait_job(c, job_id, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        st = c.get(f"/api/scans/{job_id}", headers=AUTH).json()
        if st["state"] != "running":
            return st
        time.sleep(0.02)
    raise AssertionError("scan job did not finish")


def _norm_code(location, title="Command injection", evidence="os.system(input())",
               rule_id="configs.command-injection"):
    stored, _ = FindingNormalizer().add(Finding(
        id="", severity=Severity.HIGH, title=title, evidence=evidence, location=location,
        rule_id=rule_id, cwe_ids=["CWE-78"], tool_source=["sast"]))
    return stored.to_dict()


def test_projects_api_crud_and_history_filter():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        c = _client(db, Path(d) / "settings.json")
        assert c.get("/api/projects").status_code == 401
        assert c.get("/api/projects", headers=AUTH).json() == []

        payload = {"name": "Shop API", "target_url": "http://127.0.0.1:8000", "source_path": "C:\\src\\shop",
                   "profile": "standard", "scope": ["*.example"], "tools": {"nuclei": True}, "licenses": True}
        r = c.post("/api/projects", headers=AUTH, json=payload)
        assert r.status_code == 201, r.text
        p = r.json()
        assert p["name"] == "Shop API" and p["profile"] == "standard" and p["scan_count"] == 0
        assert p["scope"] == ["*.example"] and p["tools"] == {"nuclei": True} and p["licenses"] is True

        # duplicate name, invalid values and auth/authorized fields are refused
        assert c.post("/api/projects", headers=AUTH, json={"name": "Shop API"}).status_code in (409, 422)
        for bad in ({"name": "With Auth", "auth": {"header": "X: y"}},
                    {"name": "With Auth", "authorized": True}):
            assert c.post("/api/projects", headers=AUTH, json=bad).status_code == 422
        assert c.post("/api/projects", headers=AUTH, json={"name": "x", "profile": "nope"}).status_code == 422
        assert c.post("/api/projects", headers=AUTH, json={}).status_code == 422
        assert c.post("/api/projects", headers=AUTH, json={"name": "x", "extra": 1}).status_code == 422
        assert [x["name"] for x in c.get("/api/projects", headers=AUTH).json()] == ["Shop API"]

        # partial update + validation
        r = c.put(f"/api/projects/{p['id']}", headers=AUTH,
                  json={"profile": "quick", "target_url": "http://127.0.0.1:9000"})
        assert r.status_code == 200, r.text
        assert r.json()["profile"] == "quick" and r.json()["name"] == "Shop API"
        assert r.json()["source_path"] == "C:\\src\\shop"
        assert c.put("/api/projects/99999", headers=AUTH, json={"name": "ghost"}).status_code == 404
        p2 = c.post("/api/projects", headers=AUTH, json={"name": "Second"}).json()
        assert c.put(f"/api/projects/{p2['id']}", headers=AUTH, json={"name": "Shop API"}).status_code in (409, 422)
        assert c.put(f"/api/projects/{p['id']}", headers=AUTH, json={"authorized": True}).status_code == 422
        assert c.put(f"/api/projects/{p['id']}", headers=AUTH, json={"profile": "bogus"}).status_code == 422

        # history filter by project_id; deleting a project keeps its scans (project_id becomes null)
        h = ScanHistory(db)
        sid = h.start_scan("http://127.0.0.1:9000", "", "quick", project_id=p["id"])
        h.finish_scan(sid, [], "complete")
        other = h.start_scan("http://127.0.0.1:9000", "", "quick")
        h.finish_scan(other, [], "complete")
        listed = c.get(f"/api/history?project_id={p['id']}", headers=AUTH).json()
        assert [row["id"] for row in listed] == [sid]
        assert {row["id"] for row in c.get("/api/history", headers=AUTH).json()} >= {sid, other}
        assert c.delete(f"/api/projects/{p['id']}", headers=AUTH).status_code == 204
        assert c.delete(f"/api/projects/{p['id']}", headers=AUTH).status_code == 404
        assert c.get(f"/api/history?project_id={p['id']}", headers=AUTH).json() == []
        kept = h.get_scan(sid)
        assert kept is not None and kept["project_id"] is None
        assert [x["name"] for x in c.get("/api/projects", headers=AUTH).json()] == ["Second"]


def test_bulk_suppress_and_suppression_manager_api():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        c = _client(db, Path(d) / "settings.json")
        h = ScanHistory(db)
        target = "http://app.test"
        source = "C:\\Users\\\u015amie\u0107\\projekt \u0105\u0119"     # Windows backslashes + non-ASCII
        fs = [_norm_code(f"app.py:{10 + i}", title=f"Issue {i}", evidence=f"call_{i}()", rule_id=f"rule.{i}")
              for i in range(3)]
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, fs, "complete", tools=[{"tool": "semgrep", "status": "ok"}])

        assert c.post(f"/api/history/{a}/findings/suppress-bulk",
                      json={"finding_ids": [fs[0]["id"]], "status": "accepted", "reason": "x"}).status_code == 401
        bad_bodies = [
            {"finding_ids": [], "status": "accepted", "reason": "x"},
            {"finding_ids": ["id"] * 501, "status": "accepted", "reason": "x"},
            {"finding_ids": [fs[0]["id"]], "status": "ignore", "reason": "x"},
            {"finding_ids": [fs[0]["id"]], "status": "accepted", "reason": "   "},
            {"finding_ids": [fs[0]["id"]], "status": "accepted", "reason": "x", "extra": 1},
            {"finding_ids": [fs[0]["id"]], "status": "accepted", "reason": "x", "expires_days": 0},
        ]
        for body in bad_bodies:
            assert c.post(f"/api/history/{a}/findings/suppress-bulk", headers=AUTH, json=body).status_code == 422, body
        assert c.post("/api/history/99999/findings/suppress-bulk", headers=AUTH,
                      json={"finding_ids": [fs[0]["id"]], "status": "accepted", "reason": "x"}).status_code == 404

        r = c.post(f"/api/history/{a}/findings/suppress-bulk", headers=AUTH,
                   json={"finding_ids": [fs[0]["id"], "missing", fs[1]["id"], fs[0]["id"]],
                         "status": "accepted", "reason": "release exception", "days": 7})
        assert r.status_code == 200 and r.json() == {"suppressed": 2}
        r = c.post(f"/api/history/{a}/findings/suppress-bulk", headers=AUTH,
                   json={"finding_ids": [fs[2]["id"]], "status": "false_positive",
                         "reason": "test fixture", "expires_days": 30})
        assert r.status_code == 200 and r.json() == {"suppressed": 1}
        assert h.get_scan(a)["suppressed"] == 3

        # suppression manager filters
        assert len(c.get("/api/suppressions", headers=AUTH).json()) == 3
        accepted = c.get("/api/suppressions?status=accepted", headers=AUTH).json()
        assert {r["finding_id"] for r in accepted} == {fs[0]["id"], fs[1]["id"]}
        fp = c.get("/api/suppressions?status=false_positive", headers=AUTH).json()
        assert [r["finding_id"] for r in fp] == [fs[2]["id"]]
        by_target = c.get("/api/suppressions?target=%C5%9Amie%C4%87", headers=AUTH).json()
        assert len(by_target) == 3 and all(r["source_path"] == source for r in by_target)
        assert len(c.get("/api/suppressions?include_expired=false", headers=AUTH).json()) == 3
        assert c.get("/api/suppressions?expiring_within_days=1", headers=AUTH).json() == []
        assert {r["finding_id"] for r in c.get("/api/suppressions?expiring_within_days=10", headers=AUTH).json()} == \
            {fs[0]["id"], fs[1]["id"]}
        assert c.get("/api/suppressions?status=ignore", headers=AUTH).status_code == 422
        assert c.get("/api/suppressions?expiring_within_days=0", headers=AUTH).status_code == 422

        # revoke with Windows + unicode paths
        assert c.post("/api/suppressions/revoke", headers=AUTH, json={"items": []}).status_code == 422
        assert c.post("/api/suppressions/revoke", headers=AUTH,
                      json={"items": [{"target_url": target, "source_path": source}]}).status_code == 422
        assert c.post("/api/suppressions/revoke", headers=AUTH,
                      json={"items": [{"target_url": target, "source_path": source,
                                       "finding_id": fs[0]["id"], "extra": 1}]}).status_code == 422
        r = c.post("/api/suppressions/revoke", headers=AUTH, json={"items": [
            {"target_url": target, "source_path": source, "finding_id": fs[0]["id"]},
            {"target_url": target, "source_path": source, "finding_id": "missing"},
        ]})
        assert r.status_code == 200 and r.json() == {"revoked": 1}
        assert len(c.get("/api/suppressions", headers=AUTH).json()) == 2
        assert h.get_scan(a)["suppressed"] == 2


def test_trends_route_no_collision_and_suppression_flip():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        c = _client(db, Path(d) / "settings.json")
        h = ScanHistory(db)
        p = h.create_project({"name": "Trends Project", "target_url": "http://trend.test"})
        high = _norm_code("app.py:15")
        ok_tools = [{"tool": "semgrep", "status": "ok", "findings": 1, "detail": ""}]
        sid = h.start_scan("http://trend.test", "/src", "standard", project_id=p["id"])
        h.finish_scan(sid, [high], "complete", tools=ok_tools)

        r = c.get("/api/history/trends", headers=AUTH, params={"project_id": p["id"]})
        assert r.status_code == 200, r.text        # must not collide with /api/history/{scan_id}
        trend = r.json()
        assert len(trend) == 1 and trend[0]["id"] == sid and trend[0]["project_id"] == p["id"]
        assert trend[0]["counts"]["High"] == 1 and trend[0]["verdict"] == "not_ready"
        assert trend[0]["tools_broken"] == []
        r2 = c.get("/api/history/trends", headers=AUTH,
                   params={"target_url": "http://trend.test", "source_path": "/src", "limit": 5})
        assert r2.status_code == 200 and [t["id"] for t in r2.json()] == [sid]
        assert c.get("/api/history/trends?limit=0", headers=AUTH).status_code == 422
        assert c.get("/api/history/trends?limit=101", headers=AUTH).status_code == 422

        # suppressing the only High finding flips the trend verdict to ready
        r = c.post(f"/api/history/{sid}/findings/suppress-bulk", headers=AUTH,
                   json={"finding_ids": [high["id"]], "status": "accepted", "reason": "release exception"})
        assert r.status_code == 200 and r.json() == {"suppressed": 1}
        t2 = c.get("/api/history/trends", headers=AUTH, params={"project_id": p["id"]}).json()[0]
        assert t2["counts"]["High"] == 0 and t2["total_open"] == 0 and t2["suppressed_count"] == 1
        assert t2["verdict"] == "ready"
        assert c.get(f"/api/history/{sid}", headers=AUTH).status_code == 200


def test_settings_api_validation_and_scan_apply():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        db = root / "h.db"
        sp = root / "settings.json"
        c = _client(db, sp)
        defaults = {"timeout_multiplier": 1.0, "tool_timeouts": {}, "exclude_paths": []}
        assert c.get("/api/settings").status_code == 401
        assert c.get("/api/settings", headers=AUTH).json() == defaults

        saved = c.put("/api/settings", headers=AUTH, json={
            "timeout_multiplier": 2.5,
            "tool_timeouts": {"semgrep": 1200, "sast": 300},
            "exclude_paths": ["./tests/fixtures/**", "vendor\\**"],
        })
        assert saved.status_code == 200, saved.text
        assert saved.json() == {"timeout_multiplier": 2.5, "tool_timeouts": {"semgrep": 1200, "sast": 300},
                                "exclude_paths": ["tests/fixtures/**", "vendor/**"]}
        assert c.get("/api/settings", headers=AUTH).json() == saved.json()
        assert sp.is_file()

        bad_payloads = [
            {"timeout_multiplier": 0.4},
            {"timeout_multiplier": 4.1},
            {"timeout_multiplier": "fast"},
            {"timeout_multiplier": True},
            {"tool_timeouts": {"madeup": 300}},
            {"tool_timeouts": {"semgrep": 89}},
            {"tool_timeouts": {"semgrep": "300"}},
            {"tool_timeouts": []},
            {"exclude_paths": ["../escape"]},
            {"exclude_paths": ["-bad"]},
            {"exclude_paths": "tests/**"},
            {"timeout_multiplier": 2.0, "extra": 1},
        ]
        for body in bad_payloads:
            r = c.put("/api/settings", headers=AUTH, json=body)
            assert r.status_code == 422, (body, r.status_code, r.text)
        assert c.get("/api/settings", headers=AUTH).json() == saved.json(), "invalid PUT must not change settings"

        src = root / "src"
        src.mkdir()
        captured = []

        class CaptureOrch:
            _tool_statuses = SecurityAgentOrchestrator._tool_statuses

            def __init__(self, config=None, output_dir=None, history_db=None):
                captured.append(config)
                self.config, self.scan_id, self.cancelled = config, None, False
                self.output_dir, self.history_db = output_dir, history_db

            async def run_full_scan(self, ctx):
                ctx.emit("complete", message="done")

        real = jobs.SecurityAgentOrchestrator
        jobs.SecurityAgentOrchestrator = CaptureOrch
        try:
            r = c.post("/api/scans", headers=AUTH, json={"source_path": str(src), "profile": "quick",
                                                          "exclude_paths": ["generated\\**"]})
            assert r.status_code == 202, r.text
            _wait_job(c, r.json()["id"])
            cfg = captured[-1]
            assert cfg.timeout_multiplier == 2.5 and cfg.tool_timeouts == {"semgrep": 1200, "sast": 300}
            assert cfg.exclude_paths == ["tests/fixtures/**", "vendor/**", "generated/**"]
            assert cfg.project_id is None

            r = c.post("/api/scans", headers=AUTH, json={"source_path": str(src), "exclude_paths": ["../escape"]})
            assert r.status_code == 422
            assert c.post("/api/scans", headers=AUTH,
                          json={"source_path": str(src), "project_id": 9999}).status_code == 404
            pid = c.post("/api/projects", headers=AUTH,
                         json={"name": "Scan Project", "source_path": str(src)}).json()["id"]
            r = c.post("/api/scans", headers=AUTH,
                       json={"source_path": str(src), "profile": "quick", "project_id": pid})
            assert r.status_code == 202, r.text
            _wait_job(c, r.json()["id"])
            assert captured[-1].project_id == pid
        finally:
            jobs.SecurityAgentOrchestrator = real

        r = c.post("/api/settings/reset", headers=AUTH)
        assert r.status_code == 200 and r.json() == defaults
        assert c.get("/api/settings", headers=AUTH).json() == defaults


def test_orchestrator_exclusion_events_history_and_report_disclosure():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        src = root / "proj"
        (src / "tests" / "fixtures").mkdir(parents=True)
        (src / "src").mkdir()
        (src / "tests" / "fixtures" / "fake_key.env").write_text("PASSWORD=hunter2hunter2\n", encoding="utf-8")
        (src / "src" / "app.py").write_text("print('ok')\n", encoding="utf-8")
        db = root / "h.db"
        exclude = ["tests/fixtures/**"]

        class FakeSAST:
            def __init__(self):
                self.name = "Fake SAST"
                self.exclude_paths = []
                self.ctx = None

            async def scan(self, target):
                env_path = os.path.join(target, "tests", "fixtures", "fake_key.env")
                app_path = os.path.join(target, "src", "app.py")
                return [
                    Finding(id="", severity=Severity.HIGH, title="Hardcoded secret: password",
                            type="Hardcoded secret: password", description="secret",
                            location=f"{env_path}:1", file_path=env_path, line_number=1,
                            scanner_name="sast", rule_id="secret.password", cwe_ids=["CWE-798"],
                            tool_source=["sast"], evidence="PASSWORD=hunter2hunter2"),
                    Finding(id="", severity=Severity.MEDIUM, title="Real issue", type="Real issue",
                            description="real", location=f"{app_path}:1", file_path=app_path, line_number=1,
                            scanner_name="sast", rule_id="rule.real", cwe_ids=["CWE-78"],
                            tool_source=["sast"], evidence="os.system(x)"),
                ]

        cfg = ScanConfig(source_path=str(src), profile="quick",
                         phases={"network": False, "dependency": False, "dast": False},
                         exclude_paths=exclude)
        events = []
        orch = SecurityAgentOrchestrator(config=cfg, output_dir=root / "out", history_db=db, record_history=True)
        orch.scanners["sast"] = FakeSAST()
        ctx = ScanContext(on_event=events.append)
        with mock.patch("scanners.orchestrator.adapters_for", return_value=[]):
            findings = asyncio.run(orch.run_full_scan(ctx))

        assert [f.title for f in findings] == ["Real issue"]
        assert orch._excluded_count == 1
        assert orch.scanners["sast"].exclude_paths == exclude
        emitted = [e for e in events if e.type in ("finding", "finding_updated")]
        assert len(emitted) == 1 and emitted[0].data["title"] == "Real issue"
        assert "Hardcoded secret" not in json.dumps([e.to_dict() for e in emitted])
        logs = [e.message for e in events if e.type == "log"]
        assert any("exclude" in m.lower() and "tests/fixtures/**" in m for m in logs), logs
        assert any("path exclusions: 1 pattern(s), 1 finding(s) filtered" in m for m in logs), logs

        row = ScanHistory(db).get_scan(orch.scan_id)
        assert row["exclude_paths"] == exclude and row["excluded_count"] == 1
        assert [f["title"] for f in row["findings"]] == ["Real issue"]

        c = _client(db, root / "settings.json")
        html = c.get(f"/api/history/{orch.scan_id}/report.html", headers=AUTH)
        assert html.status_code == 200
        assert "1 path pattern(s) excluded" in html.text and "1 finding(s) filtered" in html.text
        assert "tests/fixtures/**" in html.text and "Real issue" in html.text
        assert "Hardcoded secret" not in html.text
        js = c.get(f"/api/history/{orch.scan_id}/report.json", headers=AUTH)
        assert js.status_code == 200
        doc = json.loads(js.text)
        assert doc["scan"]["exclude_paths"] == exclude and doc["scan"]["excluded_count"] == 1
        assert [f["title"] for f in doc["findings"]] == ["Real issue"]


def test_config_merge_timeouts_and_adapter_flags():
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "proj"
        src.mkdir()
        cfg = ScanConfig(source_path=str(src), exclude_paths=["vendor/**"])
        apply_repo_config(cfg, RepoConfig(path="x", exclude_paths=["tests/fixtures/**", "vendor/**"]))
        assert cfg.exclude_paths == ["vendor/**", "tests/fixtures/**"]
        cfg2 = ScanConfig(source_path=str(src), exclude_paths=["vendor/**"])
        apply_repo_config(cfg2, RepoConfig(path="x", exclude_paths=None))
        assert cfg2.exclude_paths == ["vendor/**"]

    # effective_timeout 90 s floor and derived internal flags
    katana = KatanaAdapter(ScanConfig(target_url="http://127.0.0.1:9", profile="standard", timeout_multiplier=0.5))
    assert katana.effective_timeout() == 90
    kcmd = katana.build_cmd("katana", "http://127.0.0.1:9", ".")
    assert kcmd[kcmd.index("-ct") + 1] == "30s", kcmd
    katana_fixed = KatanaAdapter(ScanConfig(target_url="http://127.0.0.1:9", profile="deep",
                                            timeout_multiplier=4.0, tool_timeouts={"katana": 90}))
    assert katana_fixed.effective_timeout() == 90
    kcmd2 = katana_fixed.build_cmd("katana", "http://127.0.0.1:9", ".")
    assert kcmd2[kcmd2.index("-ct") + 1] == "30s"

    dalfox = DalfoxAdapter(ScanConfig(profile="deep", tool_timeouts={"dalfox": 90}))
    assert dalfox.effective_timeout() == 90
    dcmd = dalfox.build_cmd("dalfox", "http://127.0.0.1:9", ".")
    assert dcmd[dcmd.index("--scan-timeout") + 1] == "30"

    with tempfile.TemporaryDirectory() as wd:
        ffuf = FfufAdapter(ScanConfig(profile="standard", tool_timeouts={"ffuf": 90}))
        assert ffuf.effective_timeout() == 90
        fcmd = ffuf.build_cmd("ffuf", "http://127.0.0.1:9", wd)
        assert fcmd[fcmd.index("-maxtime") + 1] == "60"
        ferox = FeroxbusterAdapter(ScanConfig(profile="deep", tool_timeouts={"feroxbuster": 90}))
        assert ferox.effective_timeout() == 90
        xcmd = ferox.build_cmd("feroxbuster", "http://127.0.0.1:9", wd)
        assert xcmd[xcmd.index("--time-limit") + 1] == "60s"

    assert FfufAdapter(ScanConfig(profile="standard", tool_timeouts={"ffuf": 5})).effective_timeout() == 90
    assert FfufAdapter(ScanConfig(profile="standard", timeout_multiplier=0.5)).effective_timeout() == 300
    nuclei = NucleiAdapter(SimpleNamespace(profile="standard"))
    assert nuclei.timeout == 1800 and nuclei.effective_timeout() == 1800
    nuclei_scaled = NucleiAdapter(ScanConfig(profile="standard", timeout_multiplier=2.0))
    assert nuclei_scaled.timeout == 1800 and nuclei_scaled.effective_timeout() == 3600


def test_adapter_run_and_orchestrator_settings_timeouts():
    captured = {}

    class FakeAdapter(ToolAdapter):
        name = "bandit"
        ok_codes = (0,)

        def build_cmd(self, exe, target, workdir):
            return [exe]

        def parse(self, result, workdir):
            return []

    cfg = ScanConfig(source_path=".", timeout_multiplier=2.0)

    async def fake_run(cmd, ctx, timeout=None, cwd=None, **kw):
        captured["timeout"] = timeout
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch("tools.adapters.base.resolve", return_value="fake.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", fake_run):
        a = FakeAdapter(cfg)
        assert asyncio.run(a.run(".")) == [] and a.status["status"] == "ok"
    assert captured["timeout"] == 1200      # bandit base 600 * 2

    ns = NetworkScanner("http://127.0.0.1:9")
    ns.nmap_timeout = 123
    seen = {}

    async def fake_nmap(cmd, ctx, timeout=None, cwd=None, **kw):
        seen["timeout"] = timeout
        return subprocess.CompletedProcess(cmd, 0, "<nmaprun></nmaprun>", "")

    with mock.patch("scanners.network_scanner.which", return_value="nmap"), \
         mock.patch("scanners.network_scanner.arun_cmd", fake_nmap):
        assert asyncio.run(ns._scan_with_nmap("http://127.0.0.1:9")) == []
    assert seen["timeout"] == 123

    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "proj"
        src.mkdir()
        quiet = {"network": False, "sast": False, "dependency": False, "dast": False}
        cfg = ScanConfig(source_path=str(src), profile="standard", timeout_multiplier=2.0,
                         exclude_paths=["vendor/**"], phases=quiet)
        o = SecurityAgentOrchestrator(config=cfg, output_dir=Path(d) / "out", history_db=Path(d) / "h.db",
                                      record_history=False)
        asyncio.run(o.run_full_scan())
        assert o.scanners["dast"].zap_timeout == 3600       # 1800 * 2
        assert o.scanners["network"].nmap_timeout == 600    # 300 * 2
        assert o.scanners["sast"].exclude_paths == ["vendor/**"]
        assert o.scanners["dependency"].exclude_paths == ["vendor/**"]

        cfg2 = ScanConfig(source_path=str(src), profile="standard", timeout_multiplier=2.0,
                          tool_timeouts={"zap": 500, "nmap": 450}, phases=quiet)
        o2 = SecurityAgentOrchestrator(config=cfg2, output_dir=Path(d) / "out2", history_db=Path(d) / "h2.db",
                                       record_history=False)
        asyncio.run(o2.run_full_scan())
        assert o2.scanners["dast"].zap_timeout == 500 and o2.scanners["network"].nmap_timeout == 450


def test_report_html_escapes_exclusion_patterns():
    html = render_html([], target="t", exclude_paths=["<script>alert(1)</script>/**"], excluded_count=3)
    assert "1 path pattern(s) excluded" in html and "3 finding(s) filtered" in html
    assert "<script" not in html.lower() and "&lt;script&gt;" in html
    html0 = render_html([], target="t", exclude_paths=["vendor/**"], excluded_count=0)
    assert "1 path pattern(s) excluded" in html0 and "finding(s) filtered" not in html0
    assert "path pattern(s) excluded" not in render_html([])


def test_cli_settings_exclusions_and_line_drift_suppression():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        src = root / "repo"
        src.mkdir()
        (src / ".scanseal.toml").write_text('version = 1\nexclude_paths = ["vendor/**", "tests/fixtures/**"]\n',
                                           encoding="utf-8")
        settings_path = root / "settings.json"
        settings_path.write_text(json.dumps({
            "timeout_multiplier": 1.5,
            "tool_timeouts": {"bandit": 300},
            "exclude_paths": ["tests/fixtures/**"],
        }), encoding="utf-8")
        captured = []
        html_out, json_out = root / "r.html", root / "r.json"
        ok = [{"tool": "semgrep", "status": "ok"}]

        def fake_scan(cfg):
            captured.append(cfg)
            return "complete", [Finding(id="F0", severity=Severity.LOW, title="t")], ok

        rc = cli_mod.main(
            ["--source", str(src), "--html", str(html_out), "--json", str(json_out)],
            fake_scan, history_db=root / "none.db", enrich_db=root / "e.db",
            lock_name=f"Local\\ScanSeal.TestV05.{uuid.uuid4().hex}", settings_path=settings_path,
        )
        assert rc == 0
        cfg = captured[-1]
        assert cfg.timeout_multiplier == 1.5 and cfg.tool_timeouts == {"bandit": 300}
        assert cfg.exclude_paths == ["tests/fixtures/**", "vendor/**"]
        html = html_out.read_text(encoding="utf-8")
        assert "2 path pattern(s) excluded" in html and "tests/fixtures/**" in html and "vendor/**" in html
        doc = json.loads(json_out.read_text(encoding="utf-8"))
        assert doc["scan"]["exclude_paths"] == ["tests/fixtures/**", "vendor/**"]

        # line-drift suppression from history applies in CLI (same fingerprint, new line/id)
        db = root / "hist.db"
        h = ScanHistory(db)
        target, source = "", os.path.abspath(src)
        old, _ = FindingNormalizer().add(Finding(
            id="", severity=Severity.HIGH, title="Command injection", evidence="os.system(input())",
            location="app.py:15", rule_id="configs.command-injection", cwe_ids=["CWE-78"], tool_source=["sast"]))
        sid = h.start_scan(target, source, "quick")
        h.finish_scan(sid, [old.to_dict()], "complete", tools=ok)
        assert h.suppress(sid, old.id, "accepted", "known false alarm")

        moved_stored, _ = FindingNormalizer().add(Finding(
            id="", severity=Severity.HIGH, title="Command injection", evidence="os.system(input())",
            location="app.py:22", rule_id="configs.command-injection", cwe_ids=["CWE-78"], tool_source=["sast"]))

        def moved_scan(cfg):
            return "complete", [moved_stored], ok

        args = ["--source", str(src), "--fail-on", "high"]
        assert cli_mod.main(args, moved_scan, history_db=db, enrich_db=root / "e2.db",
                            lock_name=f"Local\\ScanSeal.TestV05.{uuid.uuid4().hex}",
                            settings_path=settings_path) == 0
        assert cli_mod.main(args + ["--ignore-suppressions"], moved_scan, history_db=db, enrich_db=root / "e2.db",
                            lock_name=f"Local\\ScanSeal.TestV05.{uuid.uuid4().hex}",
                            settings_path=settings_path) == 1


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("api v05: ok")
