"""GrypeAdapter parse test on output shaped like real `grype -o json` (no grype install needed)."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.grype import GrypeAdapter

SAMPLE = {"matches": [{
    "vulnerability": {
        "id": "GHSA-x84v-xcm2-53pg", "severity": "High", "dataSource": "https://github.com/advisories/GHSA-x84v-xcm2-53pg",
        "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.5}}],
        "cwes": [{"cve": "CVE-2018-18074", "cwe": "CWE-522"}],
        "fix": {"versions": ["2.20.0"], "state": "fixed"}},
    "relatedVulnerabilities": [{"id": "CVE-2018-18074", "cvss": [{"version": "2.0", "metrics": {"baseScore": 9.9}}]}],
    "artifact": {"name": "requests", "version": "2.19.0", "type": "python",
                 "locations": [{"path": "/requirements.txt"}]}}]}


def test_parse_and_merge_with_trivy():
    out = GrypeAdapter().parse(subprocess.CompletedProcess([], 0, json.dumps(SAMPLE), ""), "")
    f = out[0]
    assert f.location == "requirements.txt -> requests@2.19.0" and f.severity == Severity.HIGH
    assert f.cve_ids == ["CVE-2018-18074"] and f.cwe_ids == ["CWE-522"]
    assert f.cvss_score == 7.5                       # v3 beats the higher legacy v2 score
    assert f.remediation == "Upgrade requests to 2.20.0"
    trivy = Finding(id="TRIVY-CVE-2018-18074-requests", severity=Severity.HIGH,
                    type="Vulnerable dependency: requests (CVE-2018-18074)",
                    location="requirements.txt -> requests@2.19.0", tool_source=["Trivy"], cve_ids=["CVE-2018-18074"])
    n = FindingNormalizer()
    n.add(trivy, "dependency")
    n.add(f, "dependency")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"Trivy", "grype"}


def test_command():
    assert GrypeAdapter().build_cmd("grype", r"C:\p", "") == ["grype", r"dir:C:\p", "-o", "json", "-q"]


if __name__ == "__main__":
    test_parse_and_merge_with_trivy()
    test_command()
    print("all ok")
