"""Plan 9.17: GuardDog adapter. Fake runner and samples shaped like real `guarddog pypi|npm verify <manifest> --output-format json` output."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from scanners.normalize import FindingNormalizer
from tools.adapters import ADAPTERS
from tools.adapters.guarddog import GuardDogAdapter
from tools.registry import BY_NAME

ROOT = tempfile.mkdtemp()
RULES_PY = {"typosquatting": None, "repository_integrity_mismatch": None, "exfiltrate-sensitive-data": {}, "code-execution": {}}
PYPI = [
    {"dependency": "colorama", "version": "0.4.6", "result": {"issues": 0, "errors": {}, "results": dict(RULES_PY), "path": "x"}},
    {"dependency": "requests", "version": "2.31.0", "result": {"issues": 3, "errors": {}, "path": "x", "results": {
        **RULES_PY,
        "repository_integrity_mismatch": "Files in package differ from GitHub repository for version 2.31.0:\n* .\\LICENSE",
        "exfiltrate-sensitive-data": [{"location": "requests/x.py:4", "code": "  os.environ  ", "message": "reads environment and sends it"}],
        "typosquatting": "This package closely resembles 'request'"}}},
]
NPM = [{"dependency": "left-pad", "version": "1.3.0", "result": {"issues": 1, "errors": {}, "path": "x", "results": {
    "npm-install-script": {}, "npm-api-obfuscation": [{"location": "package\\perf\\perf.js:17", "code": "fns[name].apply(null, args);\n",
                                                       "message": "This package uses obfuscated API calls"}]}}}]
BROKEN = [{"dependency": "ghost", "version": "9.9.9", "result": {"issues": 0, "errors": {"download": "404"}, "results": {}}}]


def parse(rows, job=("pypi", "requirements.txt")):
    a = GuardDogAdapter()
    a._job = job
    out = a.parse(subprocess.CompletedProcess([], 0, "INFO: Scanning using at most 20 parallel worker threads\n\n" + json.dumps(rows), ""), "")
    return a, out


# --- registration: opt-in, network note on the Tools screen, pinned install (3.x needs nono-py, which has no Windows wheel)
spec = BY_NAME["guarddog"]
assert ADAPTERS["guarddog"] is GuardDogAdapter and GuardDogAdapter.default_on is False
assert "pypi.org" in spec.purpose and "github.com" in spec.purpose
assert spec.pip == "guarddog" and spec.pip_arg == "guarddog==2.10.0" and BY_NAME["bandit"].pip_arg == "bandit"
assert GuardDogAdapter.env["PYTHONUTF8"] == "1", "GuardDog crashes on the Windows code page without UTF-8"

# --- command: one per manifest
a = GuardDogAdapter()
a._job = ("npm", "package.json")
cmd = a.build_cmd("guarddog", ROOT, "")
assert cmd == ["guarddog", "npm", "verify", os.path.join(ROOT, "package.json"), "--output-format", "json"], cmd

# --- parse: never High, "suspicious", dependency-style location; clean packages give nothing
_, out = parse(PYPI)
assert len(out) == 3 and {f.location for f in out} == {"requirements.txt -> requests@2.31.0"}, [f.location for f in out]
by = {f.rule_id: f for f in out}
assert by["guarddog.exfiltrate-sensitive-data"].severity == Severity.MEDIUM
assert by["guarddog.repository_integrity_mismatch"].severity == Severity.LOW and by["guarddog.typosquatting"].severity == Severity.LOW
assert all(f.severity in (Severity.LOW, Severity.MEDIUM) and f.title.startswith("Suspicious package") for f in out)
assert out[0].tool_source == ["guarddog"]
assert "os.environ" in by["guarddog.exfiltrate-sensitive-data"].evidence and "requests/x.py:4" in by["guarddog.exfiltrate-sensitive-data"].description
assert parse([])[1] == [] and parse(NPM, ("npm", "package.json"))[1][0].rule_id == "guarddog.npm-api-obfuscation"
a, _ = parse(BROKEN)
assert a._errored == 1, "a package with a download error is counted"

# --- the normalizer keeps a GuardDog note apart from a Trivy CVE on the same package, and two rules apart from each other
n = FindingNormalizer(ROOT)
trivy = GuardDogAdapter().finding("", Severity.HIGH, package="requests", version="2.31.0", manifest="requirements.txt",
                                  vuln_ids=["CVE-2024-35195"], rule_id="trivy.CVE-2024-35195")
trivy.tool_source = ["trivy"]
n.add(trivy, "dependency")
for f in out:
    n.add(f, "dependency")
assert len(n.findings) == 4, [f.title for f in n.findings]


# --- run(): off unless switched on; skipped without a manifest; missing without the tool; one status event for two manifests
class Cfg:
    def __init__(self, on): self.tools = {"guarddog": on}
    def phase_enabled(self, p): return True
    def tool_enabled(self, n): return True


class Ctx:
    def __init__(self): self.events = []
    cancel = None
    def progress(self, *a, **k): pass
    def emit(self, kind, **k): self.events.append((kind, k.get("data")))


assert not GuardDogAdapter(Cfg(False)).enabled(Cfg(False)) and GuardDogAdapter(Cfg(True)).enabled(Cfg(True))
empty = tempfile.mkdtemp()
z = GuardDogAdapter(Cfg(True), Ctx())
assert asyncio.run(z.run(empty)) == [] and z.status["status"] == "skipped" and len(z.ctx.events) == 1

for name in ("requirements.txt", "package.json"):
    with open(os.path.join(ROOT, name), "w") as fh:
        fh.write("x")
with mock.patch("tools.adapters.base.resolve", return_value=None):
    z = GuardDogAdapter(Cfg(True), Ctx())
    asyncio.run(z.run(ROOT))
    assert z.status["status"] == "missing" and len(z.ctx.events) == 1, z.status

seen = []


def runner(rows_by_eco, code=0, err=""):
    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        seen.append((cmd, env))
        return subprocess.CompletedProcess(cmd, code, json.dumps(rows_by_eco[cmd[1]]), err)
    return fake_run


with mock.patch("tools.adapters.base.resolve", return_value="guarddog.exe"), mock.patch("tools.adapters.base.arun_cmd", runner({"pypi": PYPI, "npm": NPM})):
    z = GuardDogAdapter(Cfg(True), Ctx())
    got = asyncio.run(z.run(ROOT))
assert len(got) == 4 and z.status["status"] == "ok" and z.status["findings"] == 4, z.status
assert len(z.ctx.events) == 1, "two manifests, one tool_status event"
assert [c[0][1] for c in seen] == ["pypi", "npm"]
env = seen[0][1]
assert env["PYTHONUTF8"] == "1" and "GIT_CONFIG_COUNT" in env, "adds to child_env(), keeps the git hardening"

# a package that could not be downloaded must not read as a clean run
with mock.patch("tools.adapters.base.resolve", return_value="guarddog.exe"), mock.patch("tools.adapters.base.arun_cmd", runner({"pypi": BROKEN, "npm": []})):
    z = GuardDogAdapter(Cfg(True), Ctx())
    asyncio.run(z.run(ROOT))
assert z.status["status"] == "failed" and "could not be checked" in z.status["detail"], z.status

# the Windows file-lock crash is retried once
calls = []


async def flaky(cmd, ctx, timeout=None, cwd=None, env=None):
    calls.append(cmd[1])
    if len(calls) == 1:
        return subprocess.CompletedProcess(cmd, 1, "", "PermissionError: [WinError 32] locked")
    return subprocess.CompletedProcess(cmd, 0, json.dumps(PYPI), "")


os.remove(os.path.join(ROOT, "package.json"))
with mock.patch("tools.adapters.base.resolve", return_value="guarddog.exe"), mock.patch("tools.adapters.base.arun_cmd", flaky):
    z = GuardDogAdapter(Cfg(True), Ctx())
    got = asyncio.run(z.run(ROOT))
assert calls == ["pypi", "pypi"] and z.status["status"] == "ok" and len(got) == 3, (calls, z.status)
print("ok")
