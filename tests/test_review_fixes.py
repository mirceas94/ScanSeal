"""Fixes from the 6.4 review: ffuf URL with a query, path case, npm/pip-audit timeout status, hadolint command length."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.ffuf import FfufAdapter
from tools.adapters.hadolint import HadolintAdapter

a = FfufAdapter()
cmd = a.build_cmd("ffuf", "http://h:3000/app/?lang=en#x", "/tmp")
assert cmd[cmd.index("-u") + 1] == "http://h:3000/app/FUZZ", cmd

n = FindingNormalizer("")
real_name, os.name = os.name, "posix"
try:
    for p in ("src/Config.py:3", "src/config.py:3"):
        n.add(Finding(id="", type="Hardcoded secret", severity=Severity.HIGH, location=p, tool_source=["t"], cwe_ids=["CWE-798"]), "sast")
finally:
    os.name = real_name
assert len(n.findings) == 2, "different-case files must not merge off Windows"

h = HadolintAdapter()
h._files = [os.path.join("x" * 200, "Dockerfile", str(i)) for i in range(500)]
cmd = h.build_cmd("hadolint", "/", "/tmp")
assert sum(len(c) + 1 for c in cmd) < 30000 and len(cmd) < 505, len(cmd)

import scanners.dependency_scanner as ds
src = open(ds.__file__, encoding="utf-8").read()
assert "except TimeoutError" not in src and src.count("except subprocess.TimeoutExpired") >= 2
print("ok")

# --- Opus batch: adapter partial results on timeout, login note ---
import asyncio
import json as _json
import tools.adapters.base as base
from scanners.scan_config import AuthConfig, ScanConfig
import tools.adapters.nuclei as nuclei_mod
from tools.adapters.nuclei import NucleiAdapter

nuclei_mod.has_templates = lambda: True     # CI has no ~/nuclei-templates; this test is about the timeout path


async def _timeout(cmd, ctx, timeout, cwd):
    out = cmd[cmd.index("-o") + 1]
    with open(out, "w", encoding="utf-8") as fh:
        fh.write(_json.dumps({"template-id": "t1", "info": {"name": "Exposed", "severity": "high"}, "matched-at": "http://h/x"}) + "\n")
    raise subprocess.TimeoutExpired(cmd, timeout)


async def _ok(cmd, ctx, timeout, cwd):
    return subprocess.CompletedProcess(cmd, 0, "", "")

base.resolve = lambda spec: "nuclei"
base.arun_cmd = _timeout
ad = NucleiAdapter(ScanConfig(target_url="http://127.0.0.1:1"))
got = asyncio.run(ad.run("http://127.0.0.1:1"))
assert len(got) == 1 and ad.status["status"] == "timeout" and ad.status["findings"] == 1, ad.status
base.arun_cmd = _ok
ad = NucleiAdapter(ScanConfig(target_url="http://127.0.0.1:1", auth=AuthConfig(header="Authorization: Bearer abcdef")))
asyncio.run(ad.run("http://127.0.0.1:1"))
assert ad.status["status"] == "ok" and ad.status["detail"] == "", ad.status
ad_form = NucleiAdapter(ScanConfig(
    target_url="http://127.0.0.1:1",
    auth=AuthConfig(login_url="http://127.0.0.1:1/login", username="u", password="p", logged_in_regex="Sign out"),
))
asyncio.run(ad_form.run("http://127.0.0.1:1"))
assert ad_form.status["status"] == "ok" and "only ZAP" in ad_form.status["detail"], ad_form.status
print("ok (opus batch)")
