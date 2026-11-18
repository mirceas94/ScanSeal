"""Plan 9.12: zizmor adapter. Fake runner and a sample shaped like `zizmor --format json` (no zizmor install needed)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from tools.adapters.zizmor import ZizmorAdapter

SAMPLE = [
    {"ident": "template-injection", "desc": "code injection via template expansion", "url": "https://docs.zizmor.sh/audits/#template-injection",
     "determinations": {"confidence": "High", "severity": "High", "persona": "regular"},
     "locations": [{"symbolic": {"key": {"Local": {"prefix": ".", "given_path": ".github/workflows/ci.yml"}}, "kind": "Related"}, "concrete": {"location": {"start_point": {"row": 3, "column": 1}}}},
                   {"symbolic": {"key": {"Local": {"prefix": ".", "given_path": ".github/workflows/ci.yml"}}, "kind": "Primary"}, "concrete": {"location": {"start_point": {"row": 9, "column": 8}}}}],
     "ignored": False, "fixes": []},
    {"ident": "unpinned-uses", "desc": "unpinned action reference", "url": "https://docs.zizmor.sh/audits/#unpinned-uses",
     "determinations": {"confidence": "High", "severity": "Informational", "persona": "regular"},
     "locations": [{"symbolic": {"key": {"Local": {"given_path": ".github/workflows/ci.yml"}}, "kind": "Primary"}, "concrete": {"location": {"start_point": {"row": 0, "column": 0}}}}]},
    {"ident": "odd", "desc": "no location at all", "determinations": {"severity": "Strange"}, "locations": []},
]
ROOT = tempfile.mkdtemp()


def make(root, *names):
    d = os.path.join(root, ".github", "workflows")
    os.makedirs(d, exist_ok=True)
    for n in names:
        open(os.path.join(d, n), "w").write("on: push\n")


# --- applies: only with a workflow file under .github/workflows
a = ZizmorAdapter()
assert not a.applies(ROOT), "empty folder"
make(ROOT, "notes.txt")
assert not a.applies(ROOT), "no yml"
make(ROOT, "ci.yml")
assert a.applies(ROOT)

# --- command: offline always, json, no exit codes, relative workflows path, run inside the scanned folder
cmd = a.build_cmd("zizmor", ROOT, "")
assert cmd[:2] == ["zizmor", "--offline"] and "--no-exit-codes" in cmd and cmd[cmd.index("--format") + 1] == "json", cmd
assert cmd[-1] == os.path.join(".github", "workflows") and a.cwd == ROOT

# --- parse: rule id, primary location (1-based line), severity mapping, odd rows survive
out = a.parse(subprocess.CompletedProcess([], 0, json.dumps(SAMPLE), ""), "")
assert [f.rule_id for f in out] == ["zizmor.template-injection", "zizmor.unpinned-uses", "zizmor.odd"]
f0 = out[0]
assert f0.file_path == os.path.join(ROOT, ".github/workflows/ci.yml") and f0.line_number == 10 and f0.severity == Severity.HIGH, (f0.file_path, f0.line_number)
assert out[1].severity == Severity.INFO and out[1].line_number == 1
assert out[2].file_path is None and out[2].severity == Severity.MEDIUM, "an unknown level is not played down"
assert a.parse(subprocess.CompletedProcess([], 0, "", ""), "") == []

# --- run(): not applicable without workflows, "missing" without the tool, findings with a fake runner
class Cfg:
    tools = {}
    def phase_enabled(self, p): return True
    def tool_enabled(self, n): return True

empty = tempfile.mkdtemp()
z = ZizmorAdapter(Cfg())
assert asyncio.run(z.run(empty)) == [] and z.status["status"] == "skipped"
with mock.patch("tools.adapters.base.resolve", return_value=None):
    z = ZizmorAdapter(Cfg())
    asyncio.run(z.run(ROOT))
    assert z.status["status"] == "missing", z.status
seen = {}
async def fake_run(cmd, ctx, timeout=None, cwd=None):
    seen.update(cmd=cmd, cwd=cwd)
    return subprocess.CompletedProcess(cmd, 0, json.dumps(SAMPLE), "")
with mock.patch("tools.adapters.base.resolve", return_value="zizmor.exe"), mock.patch("tools.adapters.base.arun_cmd", fake_run):
    z = ZizmorAdapter(Cfg())
    got = asyncio.run(z.run(ROOT))
assert len(got) == 3 and z.status["status"] == "ok" and "--offline" in seen["cmd"] and seen["cwd"] == ROOT, (z.status, seen)
print("ok")
