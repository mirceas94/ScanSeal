"""Plan 9.18: Schemathesis adapter. Fake runner and a JUnit file shaped like a real `schemathesis run --report junit` run."""
import asyncio
import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from tools.adapters import ADAPTERS
from tools.adapters.schemathesis import SchemathesisAdapter
from tools.registry import BY_NAME

TARGET = "http://127.0.0.1:8097"
JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites errors="0" failures="3" skipped="0" tests="3" time="0.9"><testsuite name="schemathesis" tests="3">
<testcase name="GET /boom"><failure type="failure" message="ST101, ST103">1. Test Case ID: aaa

- ST101 Server error

    Server error

- ST103 Undocumented status code

    Received: 500

[500] Internal Server Error:

    `{}`

Reproduce with:

    curl -X GET http://127.0.0.1:8097/boom?id=0</failure></testcase>
<testcase name="GET /fine"><failure type="failure" message="ST201">1. Test Case ID: bbb

- ST201 Schema-violating request accepted

    Invalid data should have been rejected

Reproduce with:

    curl -X GET http://127.0.0.1:8097/fine</failure>
<failure type="failure" message="ST201">2. Test Case ID: ccc

- ST201 Schema-violating request accepted

Reproduce with:

    curl -X GET http://127.0.0.1:8097/fine?id=x</failure></testcase>
<testcase name="GET /ok"/>
</testsuite></testsuites>"""


class Cfg:
    def __init__(self, on=True, spec="api.json", profile="standard"):
        self.tools, self.api_spec, self.profile = {"schemathesis": on}, spec, profile
    def phase_enabled(self, p): return True
    def tool_enabled(self, n): return True


def build(cfg):
    a = SchemathesisAdapter(cfg)
    wd = tempfile.mkdtemp()
    return a, a.build_cmd("schemathesis", TARGET, wd), wd


# --- registration: opt-in, active (consent gate), the Tools text says what it does
spec = BY_NAME["schemathesis"]
assert ADAPTERS["schemathesis"] is SchemathesisAdapter and SchemathesisAdapter.default_on is False
assert spec.active and spec.phase == "dast" and spec.pip == spec.name == spec.exe and not spec.pip_pin
assert not SchemathesisAdapter(Cfg(False)).enabled(Cfg(False)) and SchemathesisAdapter(Cfg(True)).enabled(Cfg(True))
assert not SchemathesisAdapter(Cfg(spec="")).applies(TARGET) and SchemathesisAdapter(Cfg()).applies(TARGET), "needs a definition"

# --- command: target forced with --url, safe methods only, capped, no stateful phase, no database, runs in the temp folder
a, cmd, wd = build(Cfg())
assert cmd[:3] == ["schemathesis", "run", "api.json"] and cmd[cmd.index("--url") + 1] == TARGET
assert cmd[cmd.index("--include-method-regex") + 1] == "^(GET|HEAD|OPTIONS)$"
assert "stateful" not in cmd[cmd.index("--phases") + 1] and cmd[cmd.index("--generation-database") + 1] == "none"
for cap in ("--max-examples", "--max-failures", "--request-timeout", "--rate-limit"):
    assert cap in cmd, cap
assert "--max-time" not in cmd, "it is a budget the run fills, not a limit"
assert a.cwd == wd and a.timeout == 600 and a.env["PYTHONUTF8"] == "1"
d, dcmd, _ = build(Cfg(profile="deep"))
assert "--include-method-regex" not in dcmd and d.timeout == 1800 and dcmd[dcmd.index("--max-examples") + 1] == "100", "Deep fuzzes every method"

# --- parse: one finding per code and operation; 5xx Medium, contract problems Low
a, cmd, wd = build(Cfg())
with open(a._xml, "w", encoding="utf-8") as fh:
    fh.write(JUNIT)
out = a.parse(subprocess.CompletedProcess(cmd, 1, "", ""), wd)
assert [(f.rule_id, f.location) for f in out] == [("schemathesis.ST101", TARGET + "/boom"), ("schemathesis.ST103", TARGET + "/boom"),
                                                   ("schemathesis.ST201", TARGET + "/fine")], [(f.rule_id, f.location) for f in out]
assert [f.severity for f in out] == [Severity.MEDIUM, Severity.LOW, Severity.LOW] and out[0].tool_source == ["schemathesis"]
assert out[0].evidence.startswith("curl -X GET") and a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd) != []
os.remove(a._xml)
assert a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd) == [], "no failures, no report"
try:
    a.parse(subprocess.CompletedProcess(cmd, 1, "", ""), wd)
    raise AssertionError("failures without a report must not read as clean")
except RuntimeError:
    pass


# --- run(): skipped without a definition; missing without the tool; ok with a fake runner; a broken run is failed
class Ctx:
    cancel = None
    def __init__(self): self.events = []
    def progress(self, *a, **k): pass
    def emit(self, kind, **k): self.events.append(k.get("data"))


z = SchemathesisAdapter(Cfg(spec=""), Ctx())
assert asyncio.run(z.run(TARGET)) == [] and z.status["status"] == "skipped"
with mock.patch("tools.adapters.base.resolve", return_value=None):
    z = SchemathesisAdapter(Cfg(), Ctx())
    asyncio.run(z.run(TARGET))
    assert z.status["status"] == "missing"


def runner(code):
    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        with open(cmd[cmd.index("--report-junit-path") + 1], "w", encoding="utf-8") as fh:
            fh.write(JUNIT)
        assert env["PYTHONUTF8"] == "1" and "GIT_CONFIG_COUNT" in env and os.path.isdir(cwd)
        return subprocess.CompletedProcess(cmd, code, "", "boom")
    return fake_run


with mock.patch("tools.adapters.base.resolve", return_value="st.exe"), mock.patch("tools.adapters.base.arun_cmd", runner(1)):
    z = SchemathesisAdapter(Cfg(), Ctx())
    got = asyncio.run(z.run(TARGET))
assert len(got) == 3 and z.status["status"] == "ok", z.status
with mock.patch("tools.adapters.base.resolve", return_value="st.exe"), mock.patch("tools.adapters.base.arun_cmd", runner(2)):
    z = SchemathesisAdapter(Cfg(), Ctx())
    assert asyncio.run(z.run(TARGET)) == [] and z.status["status"] == "failed", z.status
print("ok")
