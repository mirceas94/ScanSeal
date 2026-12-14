"""PR1 (4.0-PR1): Auth header propagation, origin-scoping, logout exclusion, and centralized secret scrubbing."""
import asyncio
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from backend.jobs import Job
from scanners.data_types import Finding, Severity
from scanners.dast_scanner import DASTScanner
from scanners.events import ScanContext, ScanEvent
from scanners.graphql_audit import run_graphql_audit_sync
from scanners.history import ScanHistory
from scanners.http_auth import origin_scoped_get
from scanners.network_scanner import NetworkScanner
from scanners.normalize import FindingNormalizer
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.redact import scrub, scrub_finding
from scanners.report_export import to_sarif
from scanners.report_html import render_html
from scanners.scan_config import AuthConfig, ScanConfig
from tools.adapters.dalfox import DalfoxAdapter
from tools.adapters.feroxbuster import FeroxbusterAdapter
from tools.adapters.ffuf import FfufAdapter
from tools.adapters.httpx import HttpxAdapter
from tools.adapters.katana import KatanaAdapter
import tools.adapters.nuclei as nuclei_mod
from tools.adapters.nuclei import NucleiAdapter
from tools.adapters.schemathesis import SchemathesisAdapter
from tools.adapters.sqlmap import SqlmapAdapter
from tools.adapters.wafw00f import Wafw00fAdapter

SECRET = "test-" + "bearer-" + "placeholder"
HEADER = f"Authorization: Bearer {SECRET}"
TARGET = "http://127.0.0.1:8766"


def _auth_cfg(**kw) -> ScanConfig:
    auth = AuthConfig(header=HEADER)
    return ScanConfig(target_url=TARGET, profile=kw.pop("profile", "standard"), auth=auth, **kw)


def test_config_file_adapters_keep_secrets_off_argv():
    """Nuclei, Katana, feroxbuster, ffuf, SQLMap, and httpx must write headers to temp config files in workdir."""
    real_has = nuclei_mod.has_templates
    nuclei_mod.has_templates = lambda: True
    try:
        cfg = _auth_cfg()
        with tempfile.TemporaryDirectory() as wd:
            # Nuclei: nuclei-auth.yaml with follow-host-redirects: true, never -fr / -dr
            nuc = NucleiAdapter(cfg)
            ncmd = nuc.build_cmd("nuclei", TARGET, wd)
            assert SECRET not in " ".join(ncmd)
            assert "-config" in ncmd and "-fr" not in ncmd and "-dr" not in ncmd
            ncfg = Path(ncmd[ncmd.index("-config") + 1]).read_text(encoding="utf-8")
            assert HEADER in ncfg and "follow-host-redirects: true" in ncfg

            # Katana: headers file via -H <file>, -dr, -cos <logout_regex>
            kat = KatanaAdapter(cfg)
            kcmd = kat.build_cmd("katana", TARGET, wd)
            assert SECRET not in " ".join(kcmd)
            assert "-H" in kcmd and "-dr" in kcmd and "-cos" in kcmd
            assert kcmd[kcmd.index("-cos") + 1] == cfg.auth.logout_regex
            khdr = Path(kcmd[kcmd.index("-H") + 1]).read_text(encoding="utf-8")
            assert HEADER in khdr

            # feroxbuster: ferox-config.toml in cwd=workdir, redirects = false, dont_scan
            fx = FeroxbusterAdapter(cfg)
            fxcmd = fx.build_cmd("feroxbuster", TARGET, wd)
            assert SECRET not in " ".join(fxcmd)
            assert fx.cwd == wd
            fxcfg = (Path(wd) / "ferox-config.toml").read_text(encoding="utf-8")
            assert SECRET in fxcfg and "redirects = false" in fxcfg and "dont_scan" in fxcfg
            fx_wl = Path(fxcmd[fxcmd.index("-w") + 1]).read_text(encoding="utf-8")
            assert "\nlogout\n" not in f"\n{fx_wl}\n"

            # ffuf: ffuf.conf with followredirects = false
            ff = FfufAdapter(cfg)
            ffcmd = ff.build_cmd("ffuf", TARGET, wd)
            assert SECRET not in " ".join(ffcmd)
            assert "-config" in ffcmd and "-r" not in ffcmd
            ffcfg = Path(ffcmd[ffcmd.index("-config") + 1]).read_text(encoding="utf-8")
            assert HEADER in ffcfg and "followredirects = false" in ffcfg
            ff_wl = Path(ffcmd[ffcmd.index("-w") + 1]).read_text(encoding="utf-8")
            assert "\nlogout\n" not in f"\n{ff_wl}\n"

            # SQLMap: sqlmap.conf with [Target], [Request], ignoreRedirects = True, % escaped
            pct_cfg = ScanConfig(target_url=TARGET, auth=AuthConfig(header=f"X-Token: {SECRET}%20abc"))
            sm = SqlmapAdapter(pct_cfg)
            smcmd = sm.build_cmd("sqlmap", TARGET, wd)
            assert SECRET not in " ".join(smcmd)
            assert "-c" in smcmd
            smcfg = Path(smcmd[smcmd.index("-c") + 1]).read_text(encoding="utf-8")
            assert "[Target]" in smcfg and "[Request]" in smcfg and "ignoreRedirects = True" in smcfg
            assert f"X-Token: {SECRET}%%20abc" in smcfg

            # httpx: httpx-auth.yaml via -config, no -fr
            hx = HttpxAdapter(cfg)
            hxcmd = hx.build_cmd("httpx", TARGET, wd)
            assert SECRET not in " ".join(hxcmd)
            assert "-config" in hxcmd and "-fr" not in hxcmd
            hxcfg = Path(hxcmd[hxcmd.index("-config") + 1]).read_text(encoding="utf-8")
            assert HEADER in hxcfg

            # Dalfox & Schemathesis: -H, no follow-redirects
            dx = DalfoxAdapter(cfg)
            dxcmd = dx.build_cmd("dalfox", TARGET, wd)
            assert "-H" in dxcmd and dxcmd[dxcmd.index("-H") + 1] == HEADER
            assert "-F" not in dxcmd and "--follow-redirects" not in dxcmd

            st_cfg = _auth_cfg(api_spec="api.json")
            st = SchemathesisAdapter(st_cfg)
            stcmd = st.build_cmd("schemathesis", TARGET, wd)
            assert "-H" in stcmd and stcmd[stcmd.index("-H") + 1] == HEADER
    finally:
        nuclei_mod.has_templates = real_has


def test_temp_config_files_cleaned_up_on_ok_error_and_timeout():
    """Every adapter's temp workdir (with auth config) is removed after ok, failure, or timeout."""
    cfg = _auth_cfg()
    created_paths = []

    async def run_ok(cmd, ctx, timeout=None, cwd=None, **kw):
        created_paths.append(cmd[cmd.index("-config") + 1])
        assert os.path.isfile(created_paths[-1])
        return subprocess.CompletedProcess(cmd, 0, "", "")

    async def run_err(cmd, ctx, timeout=None, cwd=None, **kw):
        created_paths.append(cmd[cmd.index("-config") + 1])
        assert os.path.isfile(created_paths[-1])
        return subprocess.CompletedProcess(cmd, 2, "", f"failed with {SECRET}")

    async def run_timeout(cmd, ctx, timeout=None, cwd=None, **kw):
        created_paths.append(cmd[cmd.index("-config") + 1])
        assert os.path.isfile(created_paths[-1])
        raise subprocess.TimeoutExpired(cmd, timeout or 1)

    for fake in (run_ok, run_err, run_timeout):
        with mock.patch("tools.adapters.base.resolve", return_value="httpx.exe"), \
             mock.patch("tools.adapters.base.arun_cmd", fake):
            hx = HttpxAdapter(cfg)
            asyncio.run(hx.run(TARGET))
            assert not os.path.exists(created_paths[-1]), "temp auth config must be deleted"
            assert SECRET not in json.dumps(hx.status), "stderr secret must be scrubbed from status"


def test_katana_filters_logout_urls_from_crawled():
    cfg = _auth_cfg()
    k = KatanaAdapter(cfg)
    with tempfile.TemporaryDirectory() as wd:
        k.build_cmd("katana", TARGET, wd)
        lines = [
            json.dumps({"request": {"endpoint": f"{TARGET}/dashboard"}}),
            json.dumps({"request": {"endpoint": f"{TARGET}/logout"}}),
            json.dumps({"request": {"endpoint": f"{TARGET}/api/sign-out?next=/"}}),
        ]
        Path(k._out).write_text("\n".join(lines) + "\n", encoding="utf-8")
        k.parse(subprocess.CompletedProcess([], 0, "", ""), wd)
    assert cfg.crawled == [f"{TARGET}/dashboard"], cfg.crawled


def test_origin_scoped_get_strips_auth_on_cross_origin_redirect():
    """A 302 redirect to another host/port must never receive auth.header."""
    received_evil = []
    received_target = []

    class EvilHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            received_evil.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"evil")

        def log_message(self, *a):
            pass

    evil_srv = http.server.HTTPServer(("127.0.0.1", 0), EvilHandler)
    evil_port = evil_srv.server_address[1]
    threading.Thread(target=evil_srv.serve_forever, daemon=True).start()

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            received_target.append((self.path, {k.lower(): v for k, v in self.headers.items()}))
            if self.path == "/same":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
            elif self.path == "/evil":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{evil_port}/steal")
                self.end_headers()
            elif self.path == "/badscheme":
                self.send_response(302)
                self.send_header("Location", "file:///etc/passwd")
                self.end_headers()
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"ok")

        def log_message(self, *a):
            pass

    target_srv = http.server.HTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_srv.server_address[1]
    threading.Thread(target=target_srv.serve_forever, daemon=True).start()

    try:
        auth = AuthConfig(header=HEADER)
        r_same = origin_scoped_get(f"http://127.0.0.1:{target_port}/same", auth=auth, timeout=5)
        assert r_same.status_code == 200
        # Both /same and same-origin /final receive Authorization
        assert all(h.get("authorization") == f"Bearer {SECRET}" for _, h in received_target)

        r_evil = origin_scoped_get(f"http://127.0.0.1:{target_port}/evil", auth=auth, timeout=5)
        assert r_evil.status_code == 200
        assert len(received_evil) == 1
        assert "authorization" not in received_evil[0], f"secret leaked cross-origin: {received_evil[0]}"

        # Non-http(s) redirect schemes are never followed
        r_bad = origin_scoped_get(f"http://127.0.0.1:{target_port}/badscheme", auth=auth, timeout=5)
        assert r_bad.status_code == 302

        # Built-in NetworkScanner & DASTScanner send auth header on target origin
        ns = NetworkScanner(f"http://127.0.0.1:{target_port}/final")
        ns.auth = auth
        asyncio.run(ns.check_security_headers())
        assert received_target[-1][1].get("authorization") == f"Bearer {SECRET}"

        ds = DASTScanner(f"http://127.0.0.1:{target_port}/final")
        ds.zap_auth = auth
        asyncio.run(ds.check_sensitive_data_exposure())
        assert received_target[-1][1].get("authorization") == f"Bearer {SECRET}"
    finally:
        target_srv.shutdown()
        evil_srv.shutdown()


def test_schemathesis_secret_scrubbed_across_finding_events_history_and_exports():
    """A Schemathesis curl evidence quoting Authorization: Bearer SECRET must be redacted everywhere."""
    cfg = _auth_cfg(api_spec="api.json")
    f = Finding(
        id="",
        severity=Severity.MEDIUM,
        title=f"API fuzzing with {SECRET}",
        description=f"Failed request using {HEADER}",
        location=f"{TARGET}/boom?token={SECRET}",
        endpoint=f"{TARGET}/boom?token={SECRET}",
        evidence=f"curl -X GET -H '{HEADER}' {TARGET}/boom",
        tool_source=["schemathesis"],
        scanner_name="dast",
    )

    events = []
    ctx = ScanContext(on_event=events.append)
    norm = FindingNormalizer()
    SecurityAgentOrchestrator._add_findings(norm, [f], "dast", ctx, secrets=cfg.auth.secrets())
    assert len(norm.findings) == 1
    stored = norm.findings[0]
    assert SECRET not in json.dumps(stored.to_dict())
    assert "***" in (stored.evidence or "")
    assert SECRET not in json.dumps([e.to_dict() for e in events])

    # Job.add defense-in-depth scrubbing
    job = Job("j1")
    job.secrets = cfg.auth.secrets()
    raw_finding = Finding(id="F1", severity=Severity.LOW, title="x", evidence=f"curl -H '{HEADER}'")
    job.add(ScanEvent(type="finding", message=f"found {SECRET}", data=raw_finding.to_dict()))
    assert SECRET not in json.dumps(job.events)

    # SQLite history.db + JSON / SARIF / HTML exports
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        h = ScanHistory(db)
        sid = h.start_scan(TARGET, "", "standard")
        h.finish_scan(sid, [stored.to_dict()], "complete")
        scan = h.get_scan(sid)
        assert SECRET not in json.dumps(scan)
        assert SECRET not in json.dumps(to_sarif([stored]))
        assert SECRET not in render_html(scan["findings"], target=TARGET)


def test_tool_adapter_auth_status_detail():
    """Header-enabled adapters have empty detail; non-header tools explain why; form-only tools say ZAP only."""
    async def ok_run(cmd, ctx, timeout=None, cwd=None, **kw):
        return subprocess.CompletedProcess(cmd, 0, "", "")

    # 1. Header auth + header-enabled tool -> detail == ""
    with mock.patch("tools.adapters.base.resolve", return_value="httpx.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", ok_run):
        hx = HttpxAdapter(_auth_cfg())
        asyncio.run(hx.run(TARGET))
        assert hx.status["status"] == "ok" and hx.status["detail"] == "", hx.status

    # 2. Form login only (no header) -> "ran without form login (only ZAP submits login forms)"
    form_cfg = ScanConfig(
        target_url=TARGET,
        auth=AuthConfig(login_url=f"{TARGET}/login", username="u", password="p", logged_in_regex="Sign out"),
    )
    with mock.patch("tools.adapters.base.resolve", return_value="httpx.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", ok_run):
        hx = HttpxAdapter(form_cfg)
        asyncio.run(hx.run(TARGET))
        assert hx.status["detail"] == "ran without form login (only ZAP submits login forms)", hx.status

    # 3. Header auth + non-header tool (wafw00f) -> "ran without the scan's login (not applicable to this check)"
    with mock.patch("tools.adapters.base.resolve", return_value="wafw00f.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", ok_run):
        wf = Wafw00fAdapter(_auth_cfg())
        asyncio.run(wf.run(TARGET))
        assert wf.status["detail"] == "ran without the scan's login (not applicable to this check)", wf.status


def test_graphql_audit_sends_header_and_disables_redirects():
    calls = []

    class Resp:
        status_code = 200
        headers = {"Content-Type": "application/json"}
        text = '{"data":{"__typename":"Query"}}'

        def json(self):
            return {"data": {"__typename": "Query"}}

    def fake_req(method, url, **kwargs):
        calls.append((method, url, kwargs))
        return Resp()

    run_graphql_audit_sync(f"{TARGET}/graphql", auth=AuthConfig(header=HEADER), active=False, requester=fake_req)
    assert calls
    assert all(c[2].get("allow_redirects") is False for c in calls)
    assert all(c[2].get("headers", {}).get("Authorization") == f"Bearer {SECRET}" for c in calls)


def test_scrub_helper():
    assert scrub(f"http://user:pass@host/x {SECRET}", [SECRET]) == "http://***@host/x ***"
    f = Finding(id="1", severity=Severity.LOW, title=SECRET, description=SECRET, evidence=SECRET, location=SECRET, endpoint=SECRET)
    scrub_finding(f, [SECRET])
    assert all(SECRET not in (getattr(f, k) or "") for k in ("title", "description", "evidence", "location", "endpoint", "type"))


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("all ok")
