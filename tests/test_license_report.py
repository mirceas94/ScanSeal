"""Plan 9.15: Trivy license report. Sample `trivy fs --scanners license --format json` output (no Trivy needed here)."""
import asyncio
import json
import os
import sys
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from scanners.scan_config import ScanConfig
from scanners import dependency_scanner as ds
from tools.trivy_tool import parse_trivy_licenses, TrivyScanner

SAMPLE = {"Results": [{"Target": "package.json", "Class": "license", "Licenses": [
    {"Severity": "HIGH", "Category": "restricted", "PkgName": "gpl-lib", "FilePath": "package.json", "Name": "GPL-3.0", "Link": "https://spdx.org/licenses/GPL-3.0"},
    {"Severity": "CRITICAL", "Category": "forbidden", "PkgName": "agpl-lib", "FilePath": "package.json", "Name": "AGPL-3.0"},
    {"Severity": "UNKNOWN", "Category": "unknown", "PkgName": "mystery", "FilePath": "package.json", "Name": "Custom"},
    {"Severity": "LOW", "Category": "permissive", "PkgName": "mit-lib", "FilePath": "package.json", "Name": "MIT"},
]}]}

# --- off by default
assert ScanConfig().licenses is False

# --- parse: copyleft Low, forbidden capped at Medium, unknown Info, permissive not reported; rule kept apart
out = parse_trivy_licenses(json.dumps(SAMPLE))
by = {f.type: f for f in out}
assert len(out) == 3, [f.type for f in out]
gpl = by["License note: GPL-3.0 (gpl-lib)"]
assert gpl.severity == Severity.LOW and gpl.rule_id == "trivy.license" and gpl.cve_ids == []
assert gpl.location == "package.json -> gpl-lib" and "not a security vulnerability" in gpl.description
assert by["License note: AGPL-3.0 (agpl-lib)"].severity == Severity.MEDIUM, "never above Medium"
assert by["License note: Custom (mystery)"].severity == Severity.INFO
assert parse_trivy_licenses("not json") == [] and parse_trivy_licenses(json.dumps({"Results": []})) == []

# --- a license note never merges with a CVE finding for the same package
vuln = Finding(id="TRIVY-CVE-2021-1-gpl-lib", type="Vulnerable dependency: gpl-lib (CVE-2021-1)", severity=Severity.HIGH,
               location="package.json -> gpl-lib@1.0.0", tool_source=["Trivy"], cve_ids=["CVE-2021-1"], rule_id="trivy.CVE-2021-1")
n = FindingNormalizer("")
_, new_lic = n.add(gpl, "dependency")
_, new_vuln = n.add(vuln, "dependency")
assert new_lic and new_vuln and len(n.findings) == 2, "license note and CVE stay two findings"


# --- the scanner runs the license pass only when switched on, and a failure there keeps the CVE results
async def fake_scan_all(self):
    return [vuln]


def scan(flag, lic_side_effect=None):
    d = ds.DependencyScanner()
    d.root = os.path.dirname(__file__)
    d.licenses = flag
    lic = mock.AsyncMock(side_effect=lic_side_effect, return_value=out)
    with mock.patch.object(TrivyScanner, "is_installed", return_value=True), \
         mock.patch.object(TrivyScanner, "scan_all", fake_scan_all), \
         mock.patch.object(TrivyScanner, "scan_licenses", new=lic):
        return asyncio.run(d.scan_all_dependencies()), lic


res, lic = scan(False)
assert lic.await_count == 0 and res == [vuln], "off: no license pass"
res, lic = scan(True)
assert lic.await_count == 1 and len(res) == 1 + len(out), "on: license notes added after the CVEs"
res, lic = scan(True, lic_side_effect=RuntimeError("trivy db busy"))
assert res == [vuln], "a license failure keeps the CVE findings"
print("ok")
