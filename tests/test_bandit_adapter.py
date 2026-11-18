"""BanditAdapter parse test on output shaped like real `bandit -f json` (no bandit install needed)."""
import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.bandit import BanditAdapter

ROOT = r"C:\proj"
SAMPLE = {"errors": [], "results": [
    {"code": "15     os.system(cmd)\n", "filename": ROOT + r"\app.py", "issue_confidence": "HIGH",
     "issue_cwe": {"id": 78}, "issue_severity": "HIGH", "line_number": 15, "test_id": "B605",
     "issue_text": "Starting a process with a shell, possible injection detected, security issue.",
     "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b605_start_process_with_a_shell.html"},
    {"code": "x", "filename": ROOT + r"\app.py", "issue_confidence": "LOW", "issue_cwe": {"id": 89},
     "issue_severity": "MEDIUM", "line_number": 26, "test_id": "B608", "issue_text": "Possible SQL injection vector."},
]}


def test_parse_and_dedupe_with_semgrep():
    a = BanditAdapter()
    out = a.parse(subprocess.CompletedProcess([], 1, json.dumps(SAMPLE), ""), "")
    assert [f.cwe_ids for f in out] == [["CWE-78"], ["CWE-89"]]
    assert out[0].location == ROOT + r"\app.py:15" and out[0].severity == Severity.HIGH
    assert out[1].severity == Severity.LOW          # LOW confidence lowers severity one step
    semgrep = Finding(id="", severity=Severity.HIGH, type="Possible command injection: shell execution",
                      location=ROOT + r"\app.py:15", tool_source=["sast"])
    n = FindingNormalizer(ROOT)
    n.add(semgrep, "sast")
    for f in out:
        n.add(f, "sast")
    assert len(n.findings) == 2 and set(n.findings[0].tool_source) == {"sast", "bandit"}


def test_command_skips_noise():
    cmd = BanditAdapter().build_cmd("bandit", ROOT, "")
    assert cmd[:4] == ["bandit", "-r", ROOT, "-f"] and "B101" in cmd


if __name__ == "__main__":
    test_parse_and_dedupe_with_semgrep()
    test_command_skips_noise()
    print("all ok")
