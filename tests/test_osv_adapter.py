"""Plan 9.13: OSV-Scanner adapter. Fake runner and a sample shaped like `osv-scanner scan source --format json` (no install needed)."""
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
from tools.adapters.osv import OsvAdapter
from tools.registry import BY_NAME, DOWNLOADS

ROOT = tempfile.mkdtemp()
LOCK = os.path.join(ROOT, "web", "package-lock.json")
SAMPLE = {"results": [{"source": {"path": LOCK, "type": "lockfile"}, "packages": [
    {"package": {"name": "lodash", "version": "4.17.20", "ecosystem": "npm"},
     "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command injection in lodash",
                          "database_specific": {"severity": "HIGH"}, "references": [{"url": "https://example.test/adv"}],
                          "affected": [{"package": {"name": "lodash"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}],
     "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "max_severity": "7.2"}]},
    {"package": {"name": "evil-pkg", "version": "1.0.0", "ecosystem": "npm"},
     "vulnerabilities": [{"id": "MAL-2024-1234", "aliases": [], "summary": "Malicious code in evil-pkg"}], "groups": []},
    {"package": {"name": "scoreonly", "version": "2.0.0", "ecosystem": "PyPI"},
     "vulnerabilities": [{"id": "PYSEC-2020-1", "aliases": []}], "groups": [{"ids": ["PYSEC-2020-1"], "max_severity": "9.8"}]},
]}]}


def parse(data):
    a = OsvAdapter()
    a.build_cmd("osv-scanner", ROOT, "")
    return a.parse(subprocess.CompletedProcess([], 1, json.dumps(data) if data is not None else "", ""), "")


# --- registration: opt-in (it contacts osv.dev), the Tools screen text says so, pinned download is a bare exe
assert ADAPTERS["osv-scanner"] is OsvAdapter and OsvAdapter.default_on is False
assert "osv.dev" in BY_NAME["osv-scanner"].purpose
assert DOWNLOADS["osv-scanner"].url.endswith(".exe") and DOWNLOADS["osv-scanner"].member == "osv-scanner.exe"
assert 1 in OsvAdapter.ok_codes and 128 in OsvAdapter.ok_codes, "1 = found, 128 = no packages: neither is a failure"

# --- command
cmd = OsvAdapter().build_cmd("osv-scanner", ROOT, "")
assert cmd[:4] == ["osv-scanner", "scan", "source", "-r"] and cmd[-1] == ROOT and "json" in cmd
assert "--no-resolve" in cmd, "a guessed transitive version is a false Critical"

# --- parse
out = parse(SAMPLE)
assert len(out) == 3
lodash, mal, score = out
assert lodash.severity == Severity.HIGH and lodash.cve_ids == ["CVE-2021-23337"]
assert lodash.location == "web/package-lock.json -> lodash@4.17.20", lodash.location
assert "4.17.21" in lodash.remediation and lodash.tool_source == ["osv-scanner"]
assert mal.severity == Severity.HIGH and mal.description.startswith("Known malicious package"), "a malicious package is High"
assert score.severity == Severity.CRITICAL, "no named severity: the group's CVSS score decides"
assert parse(None) == [] and parse({"results": []}) == []

# --- a CVE that Trivy already reports is merged, not doubled
n = FindingNormalizer(ROOT)
trivy = OsvAdapter().finding("", Severity.MEDIUM, package="lodash", version="4.17.20", manifest="web/package-lock.json",
                             vuln_ids=["CVE-2021-23337"], rule_id="trivy.CVE-2021-23337")
trivy.tool_source = ["trivy"]
_, new1 = n.add(trivy, "dependency")
_, new2 = n.add(parse(SAMPLE)[0], "dependency")
assert new1 and not new2 and len(n.findings) == 1, "same package and CVE: one finding"
assert sorted(n.findings[0].tool_source) == ["osv-scanner", "trivy"] and n.findings[0].severity == Severity.HIGH


# --- run(): off unless switched on; missing without the tool; findings with a fake runner
class Cfg:
    def __init__(self, on): self.tools = {"osv-scanner": on}
    def phase_enabled(self, p): return True
    def tool_enabled(self, n): return True


assert not OsvAdapter(Cfg(False)).enabled(Cfg(False)) and OsvAdapter(Cfg(True)).enabled(Cfg(True))
with mock.patch("tools.adapters.base.resolve", return_value=None):
    z = OsvAdapter(Cfg(True))
    asyncio.run(z.run(ROOT))
    assert z.status["status"] == "missing", z.status


async def fake_run(cmd, ctx, timeout=None, cwd=None):
    return subprocess.CompletedProcess(cmd, 1, json.dumps(SAMPLE), "")


with mock.patch("tools.adapters.base.resolve", return_value="osv-scanner.exe"), mock.patch("tools.adapters.base.arun_cmd", fake_run):
    z = OsvAdapter(Cfg(True))
    got = asyncio.run(z.run(ROOT))
assert len(got) == 3 and z.status["status"] == "ok", z.status
print("ok")
