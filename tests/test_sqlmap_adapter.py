"""SqlmapAdapter on stdout shaped like real sqlmap output, plus the safety limits of its command line."""
import os
import subprocess
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from scanners.scan_config import ScanConfig
from tools.adapters import adapters_for
from tools.adapters.sqlmap import SqlmapAdapter

CRAWL = """[18:36:22] [INFO] found a total of 2 targets
[1/2] URL:
GET http://127.0.0.1:8766/user?id=1
[18:36:22] [INFO] testing URL 'http://127.0.0.1:8766/user?id=1'
sqlmap identified the following injection point(s) with a total of 49 HTTP(s) requests:
---
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1454=1454

    Type: UNION query
    Title: Generic UNION query (NULL) - 2 columns
    Payload: id=1 UNION ALL SELECT NULL,CHAR(113)-- jKIP
---
[18:36:25] [INFO] testing URL 'http://127.0.0.1:8766/search?q=a'
[18:36:27] [WARNING] GET parameter 'q' does not seem to be injectable
"""
SINGLE = CRAWL.replace("[18:36:22] [INFO] testing URL 'http://127.0.0.1:8766/user?id=1'\n", "").split("[18:36:25]")[0]


def parse(out, target="http://127.0.0.1:8766/user?id=1"):
    a = SqlmapAdapter(SimpleNamespace(profile="standard"))
    a.applies(target)
    return a.parse(subprocess.CompletedProcess([], 0, out, ""), ".")


def test_parse_crawl_and_single_url():
    for out in (CRAWL, SINGLE):
        f, = parse(out)
        assert f.severity == Severity.HIGH and f.title == "SQL injection" and f.cwe_ids == ["CWE-89"]
        assert f.location == "http://127.0.0.1:8766/user (param: id)" and "boolean-based blind" in f.description
        assert f.evidence.endswith("id=1 AND 1454=1454") and f.tool_source == ["sqlmap"]
    assert parse("[INFO] all tested parameters do not appear to be injectable") == []


def test_crash_is_failure_not_zero_findings():
    try:
        parse("Traceback (most recent call last):\n  File x\nValueError: boom")
        raise AssertionError("crash accepted as 0 findings")
    except ValueError as e:
        assert "boom" in str(e)


def test_merges_with_zap_sqli():
    zap = Finding(id="", severity=Severity.HIGH, type="SQL Injection - SQLite",
                  location="http://127.0.0.1:8766/user (param: id)", tool_source=["ZAP"], cwe_ids=["CWE-89"])
    n = FindingNormalizer()
    n.add(zap, "dast")
    n.add(parse(CRAWL)[0], "dast")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"ZAP", "sqlmap"}


def test_command_stays_on_the_safe_side():
    for prof in ("standard", "deep"):
        c = SqlmapAdapter(SimpleNamespace(profile=prof)).build_cmd("sqlmap", "http://h/?a=1", "w")
        assert c[c.index("--risk") + 1] == "1" and c[c.index("--technique") + 1] == "BEUT" and "--batch" in c
        assert c[c.index("--threads") + 1] == "1"
        ans = c[c.index("--answers") + 1]  # --batch alone says Y to "extending provided level/risk" and "exploit"
        assert "extending provided=N" in ans and "exploit this SQL injection=N" in ans
        banned = ("--dump", "--dump-all", "--passwords", "--sql-shell", "--os-shell", "--os-cmd", "--file-write",
                  "--file-read", "--tamper", "--users", "--dbs", "--tables", "--risk=2", "--risk=3")
        assert not [a for a in c if a.split("=")[0] in banned or a.startswith("--os-") or a.startswith("--file-")]
    d = SqlmapAdapter(SimpleNamespace(profile="deep")).build_cmd("s", "u", "w")
    assert d[d.index("--crawl") + 1] == "2" and d[d.index("--level") + 1] == "2"  # Deep: wider, never riskier


def test_only_runs_when_switched_on_and_is_gated():
    names = lambda cfg: [a.name for a in adapters_for("dast", cfg)]
    assert "sqlmap" not in names(ScanConfig(profile="standard")) and "sqlmap" not in names(ScanConfig(profile="deep"))
    assert "sqlmap" in names(ScanConfig(profile="standard", tools={"sqlmap": True}))
    assert "sqlmap" not in names(ScanConfig(profile="quick", tools={"sqlmap": False}))
    try:
        check_scan_allowed(ScanConfig(target_url="http://example.com", profile="standard", tools={"sqlmap": True}))
        raise AssertionError("gate bypassed")
    except AuthorizationError:
        pass


if __name__ == "__main__":
    for t in (test_parse_crawl_and_single_url, test_crash_is_failure_not_zero_findings, test_merges_with_zap_sqli,
              test_command_stays_on_the_safe_side, test_only_runs_when_switched_on_and_is_gated):
        t()
    print("all ok")
