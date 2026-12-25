"""Tests for the ToolAdapter base, scoped progress, per-tool config and orchestrator wiring.
A fake adapter runs the current Python interpreter, so no scanner needs to be installed."""
import asyncio
import json
import os
import sys
import tempfile
import threading
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tools.adapters.base as base
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.data_types import Finding, Severity
from scanners.events import CancelToken, ScanCancelled, ScanContext
from scanners.normalize import FindingNormalizer
from scanners.scan_config import ScanConfig
from tools.adapters import ADAPTERS, ToolAdapter, adapters_for, severity_from

PY = sys.executable
OUT = json.dumps([{"file": "app.py", "line": 3, "msg": "shell injection", "cwe": 78, "sev": "HIGH"}])


class Fake(ToolAdapter):
    name = "bandit"          # any registry name in the sast phase
    ok_codes = (0, 1)
    script = f"print({OUT!r})"

    def build_cmd(self, exe, target, workdir):
        return [exe, "-c", self.script]

    def parse(self, result, workdir):
        return [self.finding(d["msg"], severity_from(d["sev"]), file=d["file"], line=d["line"], cwe=[d["cwe"]])
                for d in json.loads(result.stdout)]


class isolated:
    """Restore the adapter registry and base.resolve after each test (pytest never runs __main__)."""
    def __enter__(self):
        self.adapters, self.resolve = dict(ADAPTERS), base.resolve
        return self

    def __exit__(self, *exc):
        ADAPTERS.clear()
        ADAPTERS.update(self.adapters)
        base.resolve = self.resolve


def run(adapter, exe=PY, events=None, cancel=None):
    base.resolve = lambda spec: exe
    ctx = ScanContext(on_event=(events.append if events is not None else None), cancel=cancel)
    ctx.plan([("sast", 1)])
    ctx.start_phase("sast")
    adapter.ctx = ctx.scope(50, 100, adapter.name)
    return asyncio.run(adapter.run("."))


def test_ok_and_progress():
    ev = []
    with isolated():
        fs = run(Fake(), events=ev)
    assert len(fs) == 1 and fs[0].location == "app.py:3" and fs[0].cwe_ids == ["CWE-78"]
    assert fs[0].severity == Severity.HIGH and fs[0].tool_source == ["bandit"]
    st = [e for e in ev if e.type == "tool_status"]
    assert len(st) == 1 and st[0].data["status"] == "ok" and st[0].data["findings"] == 1
    prog = [e for e in ev if e.type == "progress"]
    assert prog[0].pct == 50 and prog[-1].pct == 100 and prog[-1].tool_pct == 100 and prog[-1].tool == "bandit"


def test_progress_rises_while_running():
    ev = []
    a = Fake(); a.script = "import time; time.sleep(3)"
    with isolated():
        run(a, events=ev)
    mid = [e.tool_pct for e in ev if e.type == "progress" and e.tool_pct and 0 < e.tool_pct < 100]
    assert mid and max(mid) < 90


def test_missing_failed_badparse_timeout():
    with isolated():
        _missing_failed_badparse_timeout()


def _missing_failed_badparse_timeout():
    a = Fake()
    assert run(a, exe=None) == [] and a.status["status"] == "missing"
    a = Fake(); a.script = "import sys; sys.stderr.write('boom'); sys.exit(2)"
    assert run(a) == [] and a.status["status"] == "failed" and "boom" in a.status["detail"]
    a = Fake(); a.script = "print('not json')"
    assert run(a) == [] and a.status["status"] == "failed" and "parse" in a.status["detail"]
    a = Fake(); a.script = "import time; time.sleep(30)"; a.effective_timeout = lambda: 1  # bypass the 90 s floor
    assert run(a) == [] and a.status["status"] == "timeout"


def test_cancel_propagates():
    tok = CancelToken()
    a = Fake(); a.script = "import time; time.sleep(30)"
    threading.Timer(1.0, tok.cancel).start()
    try:
        with isolated():
            run(a, cancel=tok)
        raise AssertionError("cancel did not propagate")
    except ScanCancelled:
        pass


def test_cmd_wrapper_injection_refused():
    with tempfile.TemporaryDirectory() as d:
        marker = Path(d) / "pwned.txt"
        wrapper = Path(d) / "tool.cmd"
        wrapper.write_text("@echo off\r\necho %*\r\n")

        class Inj(Fake):
            def build_cmd(self, exe, target, workdir):
                return [exe, f"http://127.0.0.1/?a=1&echo x>{marker}"]

        a = Inj()
        with isolated():
            assert run(a, exe=str(wrapper)) == [] and a.status["status"] == "failed"
        assert "cmd.exe" in a.status["detail"] and not marker.exists()


def test_dependency_finding_merges_with_trivy():
    mine = Fake().finding("x", Severity.HIGH, package="Flask", version="0.12.2", manifest="requirements.txt",
                          vuln_ids=["GHSA-562c-5r94-xh97", "CVE-2018-1000656"])
    assert mine.location == "requirements.txt -> Flask@0.12.2"
    assert mine.title == "Vulnerable dependency: Flask (CVE-2018-1000656)"
    trivy = Finding(id="TRIVY-CVE-2018-1000656-flask", severity=Severity.HIGH,
                    type="Vulnerable dependency: flask (CVE-2018-1000656)",
                    location="requirements.txt -> flask@0.12.2", tool_source=["Trivy"], cve_ids=["CVE-2018-1000656"])
    n = FindingNormalizer()
    n.add(trivy, "dependency")
    n.add(mine, "dependency")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"Trivy", "bandit"}


def test_config_and_gate():
    try:
        ScanConfig(tools={"nope": True})
        raise AssertionError("unknown tool accepted")
    except ValueError:
        pass
    assert not ScanConfig(profile="quick").tool_enabled("nuclei")       # active tool off in Quick
    assert ScanConfig(profile="standard").tool_enabled("nuclei")
    assert ScanConfig(profile="quick").tool_enabled("bandit")
    assert not ScanConfig(tools={"bandit": False}).tool_enabled("bandit")
    # Tiered profile defaults: heavy/second-engine passive tools start at Standard; recursive/deep XSS start at Deep
    for n in ("checkov", "trufflehog", "grype"):
        assert not ScanConfig(profile="quick").tool_enabled(n)
        assert ScanConfig(profile="standard").tool_enabled(n)
        assert ScanConfig(profile="quick", tools={n: True}).tool_enabled(n)
    for n in ("feroxbuster", "dalfox"):
        assert not ScanConfig(profile="quick").tool_enabled(n)
        assert not ScanConfig(profile="standard").tool_enabled(n)
        assert ScanConfig(profile="deep").tool_enabled(n)
        assert ScanConfig(profile="standard", tools={n: True}).tool_enabled(n)
    try:  # attack tool switched on in Quick against a remote host needs consent
        check_scan_allowed(ScanConfig(target_url="http://example.com", profile="quick", tools={"nuclei": True}))
        raise AssertionError("gate bypassed")
    except AuthorizationError:
        pass
    check_scan_allowed(ScanConfig(target_url="http://example.com", profile="quick"))  # passive: fine
    cfg = ScanConfig(source_path=".")
    check_scan_allowed(cfg)
    assert os.path.isabs(cfg.source_path)
    for t in ("nuclei", "grype", "sslyze", "bandit", "nmap", "zap"):  # real adapters + switchable built-ins
        ScanConfig(tools={t: False})
    try:  # a wired tool that ignores toggles must be rejected, not silently ignored
        ScanConfig(tools={"semgrep": False})
        raise AssertionError("ignored toggle accepted")
    except ValueError:
        pass


def test_builtin_toggles_reach_scanners():
    from scanners.orchestrator import SecurityAgentOrchestrator
    with tempfile.TemporaryDirectory() as d:
        def apply(cfg):  # run only the setup part: no phase can run on an unreachable loopback port
            o = SecurityAgentOrchestrator(config=cfg, output_dir=Path(d) / "out", history_db=Path(d) / "h.db")
            cfg.phases.update({p: False for p in ("network", "sast", "dependency", "dast")})
            asyncio.run(o.run_full_scan())
            return o.scanners["network"].use_nmap, o.scanners["dast"].use_zap
        assert apply(ScanConfig(target_url="http://127.0.0.1:9", profile="standard", tools={"nmap": False})) == (False, True)
        assert apply(ScanConfig(target_url="http://127.0.0.1:9", profile="quick", tools={"nmap": True, "zap": False})) == (True, False)
        assert apply(ScanConfig(target_url="http://127.0.0.1:9", profile="quick")) == (False, True)
    try:  # nmap switched on in Quick against a remote host needs consent
        check_scan_allowed(ScanConfig(target_url="http://example.com", profile="quick", tools={"nmap": True}))
        raise AssertionError("gate bypassed")
    except AuthorizationError:
        pass


def test_adapter_gets_config():
    with isolated():
        ADAPTERS.clear()
        ADAPTERS["bandit"] = Fake
        cfg = ScanConfig(source_path=".", profile="deep")
        assert adapters_for("sast", cfg)[0].config is cfg


def test_orchestrator_runs_adapter():
    from scanners.orchestrator import SecurityAgentOrchestrator
    with isolated():
        base.resolve = lambda spec: PY
        ADAPTERS.clear()
        ADAPTERS["bandit"] = Fake
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "proj"
            src.mkdir()
            (src / "app.py").write_text("print(1)\n")
            ev = []
            o = SecurityAgentOrchestrator(config=ScanConfig(source_path=str(src), profile="quick",
                                                            phases={"dependency": False}),
                                          output_dir=Path(d) / "out", history_db=Path(d) / "h.db")
            assert [a.name for a in adapters_for("sast", o.config)] == ["bandit"]
            fs = asyncio.run(o.run_full_scan(ScanContext(on_event=ev.append)))
            assert any("bandit" in f.tool_source for f in fs)
            st = [e.data for e in ev if e.type == "tool_status" and e.data["tool"] == "bandit"]  # built-ins report too
            assert st == [{"tool": "bandit", "status": "ok", "findings": 1, "detail": ""}], st
            pcts = [e.overall for e in ev if e.type in ("progress", "phase_done")]
            assert pcts == sorted(pcts)  # overall bar never goes backwards


if __name__ == "__main__":
    real = base.resolve
    try:
        for t in (test_ok_and_progress, test_progress_rises_while_running, test_missing_failed_badparse_timeout, test_cancel_propagates,
                  test_cmd_wrapper_injection_refused, test_dependency_finding_merges_with_trivy,
                  test_config_and_gate, test_builtin_toggles_reach_scanners, test_adapter_gets_config,
                  test_orchestrator_runs_adapter):
            t()
            print("ok", t.__name__)
    finally:
        base.resolve = real
    print("all ok")
