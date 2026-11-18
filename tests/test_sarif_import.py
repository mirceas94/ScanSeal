"""Plan 9.16: SARIF import into History. Untrusted file: caps, strict structure, nothing opened or fetched."""
import builtins
import json
import os
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.server import create_app
from scanners.data_types import Finding, Severity
from scanners.report_export import to_sarif
from scanners.sarif_import import MAX_BYTES, MAX_RESULTS, SarifError, parse_sarif

TOKEN = "t" * 24
H = {"Authorization": f"Bearer {TOKEN}"}


def doc(results, rules=None, version="2.1.0", name="CodeQL"):
    return {"version": version, "runs": [{"tool": {"driver": {"name": name, "rules": rules or []}}, "results": results}]}


def res(rule="js/xss", level=None, text="Unsafe output", uri="src/app.js", line=12, **extra):
    r = {"ruleId": rule, "message": {"text": text},
         "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}], **extra}
    if level:
        r["level"] = level
    return r


def raw(d):
    return json.dumps(d).encode()


def refused(data, part):
    try:
        parse_sarif(data)
    except SarifError as e:
        assert part in str(e), str(e)
        return
    raise AssertionError("accepted: " + part)


# --- a valid file: severity mapping (security-severity first, then level, default warning), tool label, CWE, location
rules = [{"id": "js/xss", "shortDescription": {"text": "Reflected XSS"}, "help": {"text": "Escape the output."},
          "helpUri": "https://codeql.example/xss", "properties": {"tags": ["external/cwe/cwe-079", "security"]}},
         {"id": "js/bad-link", "helpUri": "javascript:alert(1)"}]
results = [res(properties={"security-severity": "9.6"}), res("js/xss", "error", line=1), res("a", "warning"), res("b", "note"),
           res("c", "none"), res("d"), res("e", properties={"security-severity": "5.0"}), res("js/bad-link", "note"),
           res("f", properties={"security-severity": "nan"}, level="error")]
found, tools = parse_sarif(raw(doc(results, rules)))
sev = [f.severity for f in found]
assert sev == [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO, Severity.MEDIUM, Severity.MEDIUM,
               Severity.LOW, Severity.HIGH], sev
f = found[0]
assert f.title == "Reflected XSS" and f.scanner_name == "CodeQL (imported)" and f.tool_source == ["CodeQL (imported)"]
assert f.cwe_ids == ["CWE-79"] and f.remediation == "Escape the output." and f.references == ["https://codeql.example/xss"]
assert f.file_path == "src/app.js" and f.line_number == 12 and f.location == "src/app.js:12"
assert found[7].references == [], "a javascript: link is dropped"
assert tools == [{"tool": "CodeQL (imported)", "status": "ok", "findings": 9, "detail": "imported from a SARIF file"}]

# --- refused with a plain message: wrong version, not JSON, not SARIF, too big, too many results, too many runs
refused(raw(doc([], version="2.0.0")), "2.1.0")
refused(b"{not json", "not valid JSON")
refused(b"\xff\xfe\x00", "not valid JSON")
refused(b"[1, 2]", "no SARIF runs")
refused(raw({"version": "2.1.0"}), "no SARIF runs")
refused(b" " * (MAX_BYTES + 1), "larger than")
refused(raw(doc([res(line=i + 1) for i in range(MAX_RESULTS + 1)])), "more than")
refused(raw({"version": "2.1.0", "runs": [{}] * 21}), "more than 20 runs")
assert parse_sarif(raw({"version": "2.1.0", "runs": []})) == ([], [])
junk, _ = parse_sarif(raw(doc([5, None, "x", {"message": 3, "locations": "no", "ruleIndex": "z", "level": ["error"]}])))
assert len(junk) == 4 and all(isinstance(j, Finding) for j in junk), "odd shapes do not crash it"

# --- nothing outside the file is read: a path or URL in it stays text
paths = doc([res(uri="file:///C:/Windows/win.ini"), res(uri="../../../etc/passwd"), res(uri="http://169.254.169.254/x")])


def no_open(*a, **k):
    raise AssertionError(f"parse_sarif opened {a[0]!r}")


with mock.patch("builtins.open", no_open), mock.patch("socket.socket", side_effect=AssertionError("network")):
    out, _ = parse_sarif(raw(paths))
assert [o.file_path for o in out] == ["file:///C:/Windows/win.ini", "../../../etc/passwd", "http://169.254.169.254/x"]

# --- our own SARIF export imports back
mine = to_sarif([Finding(id="x", severity=Severity.HIGH, title="SQL injection", description="d", file_path="a.py", line_number=3,
                         rule_id="bandit.B608", scanner_name="sast", tool_source=["Bandit"])])
back, _ = parse_sarif(raw(mine))
assert len(back) == 1 and back[0].severity in (Severity.HIGH, Severity.MEDIUM) and back[0].file_path == "a.py" and back[0].line_number == 3

# --- the API: import makes a finished scan "imported", findings are normalized and readable, bad files are 422
db = os.path.join(tempfile.mkdtemp(), "h.db")
c = TestClient(create_app(TOKEN, history_db=db), base_url="http://127.0.0.1:8731")
r = c.post("/api/history/import?name=C:\\x\\codeql.sarif", content=raw(doc(results[:3] + [results[0]], rules)), headers=H)
assert r.status_code == 201 and r.json()["total"] == 3, r.text            # the repeated result is merged by the normalizer
sid = r.json()["id"]
row = c.get("/api/history", headers=H).json()[0]
assert row["profile"] == "imported" and row["source_path"] == "imported: codeql.sarif" and row["status"] == "complete" and row["total"] == 3, row
scan = c.get(f"/api/history/{sid}", headers=H).json()
assert {f["scanner_name"] for f in scan["findings"]} == {"CodeQL (imported)"} and all(f["id"].startswith("SA-") for f in scan["findings"])
assert c.get(f"/api/history/{sid}/report.sarif", headers=H).status_code == 200, "an imported scan exports like any other"
for body, code in ((b"nope", 422), (raw(doc([], version="1.0")), 422), (b"x" * (MAX_BYTES + 1), 413)):
    bad = c.post("/api/history/import", content=body, headers=H)
    assert bad.status_code == code and "detail" in bad.json(), (bad.status_code, bad.text[:100])
assert len(c.get("/api/history", headers=H).json()) == 1, "a refused file stores nothing"
assert c.post("/api/history/import", content=raw(doc([])), headers={}).status_code == 401, "the bearer token is still required"
assert c.post("/api/scans", content=b"x" * (300 * 1024), headers=H).status_code == 413, "every other route keeps the small body cap"
print("ok")
