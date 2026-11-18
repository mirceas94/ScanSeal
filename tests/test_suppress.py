"""Plan 9.1: suppress / accept-risk findings (store, diff, API, exports)."""
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.server import create_app
from scanners.history import ScanHistory

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
F = lambda i, sev="High": {"id": i, "severity": sev, "title": f"title-{i}", "location": "x"}

tmp = tempfile.mkdtemp()
db = Path(tmp) / "h.db"
h = ScanHistory(db)
a = h.start_scan("http://x", "", "quick")
h.finish_scan(a, [F("1"), F("2", "Low")])
b = h.start_scan("http://x", "", "quick")
h.finish_scan(b, [F("1"), F("2", "Low"), F("3")])
other = h.start_scan("http://y", "", "quick")       # same finding id on another target
h.finish_scan(other, [F("1")])
src = h.start_scan("", "C:/code", "quick")          # same id on a source folder
h.finish_scan(src, [F("1")])


def flagged(scan_id):
    return sorted(f["id"] for f in h.get_scan(scan_id)["findings"] if "suppressed" in f)


# 1. suppress applies to every scan of the same target + source, and to nothing else
assert flagged(a) == [] and h.get_scan(a)["suppressed"] == 0
assert h.suppress(a, "1", "accepted", "known, fixed next sprint")
assert flagged(a) == ["1"] and flagged(b) == ["1"], "same target + source: both scans"
assert flagged(other) == [] and flagged(src) == [], "another target or source must not be hidden"
s = next(f for f in h.get_scan(b)["findings"] if f["id"] == "1")["suppressed"]
assert s["status"] == "accepted" and s["reason"] == "known, fixed next sprint" and s["expires"] is None
assert h.get_scan(b)["suppressed"] == 1
assert h.get_scan(b)["counts"] == {"High": 2, "Low": 1}, "stored counts stay raw"

# 2. unknown scan / finding / status
assert not h.suppress(a, "nope", "accepted", "x") and not h.suppress(9999, "1", "accepted", "x")
assert not h.unsuppress(a, "nope")
try:
    h.suppress(a, "2", "ignore", "x")
    raise SystemExit("FAIL: an unknown status must be refused")
except ValueError:
    pass

# 3. diff: a suppressed finding never comes back as new, fixed or unchanged
assert h.suppress(b, "3", "false_positive", "scanner bug")
df = h.diff(a, b)
assert [f["id"] for f in df["new_findings"]] == [] and [f["id"] for f in df["unchanged"]] == ["2"], df
assert df["suppressed"] == 2

# 4. expiry: an expired row no longer applies
with closing(sqlite3.connect(db)) as c, c:
    c.execute("UPDATE suppressions SET expires=? WHERE finding_id='3'", (time.time() - 5,))
assert flagged(b) == ["1"], "an expired suppression must not apply"
assert h.suppress(b, "2", "accepted", "later", days=30)
exp = next(f for f in h.get_scan(b)["findings"] if f["id"] == "2")["suppressed"]["expires"]
assert 29 * 86400 < exp - time.time() < 31 * 86400

# 5. undo (also of an expired row), and the schema migrates an old database
assert h.unsuppress(a, "1") and h.unsuppress(b, "2") and h.unsuppress(b, "3")
assert flagged(a) == [] and flagged(b) == []
old_db = Path(tmp) / "old.db"
with closing(sqlite3.connect(old_db)) as c, c:
    c.executescript("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL NOT NULL, finished REAL, "
                    "target_url TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '', profile TEXT NOT NULL, "
                    "status TEXT NOT NULL DEFAULT 'running', total INTEGER NOT NULL DEFAULT 0, "
                    "counts TEXT NOT NULL DEFAULT '{}');")
assert not ScanHistory(old_db).suppress(1, "1", "accepted", "x")   # opening it creates the table; scan 1 does not exist
ScanHistory(old_db)                                                 # opening twice is fine

# 6. API
c = TestClient(create_app(TOKEN, history_db=db), base_url="http://127.0.0.1:8731")
url = lambda scan, fid="1": f"/api/history/{scan}/findings/{fid}/suppress"
ok = {"status": "false_positive", "reason": "  test fixture  "}
assert c.post(url(b), json=ok).status_code in (401, 403), "needs the token"
assert c.post(url(b), json=ok, headers=AUTH).status_code == 204
got = c.get(f"/api/history/{b}", headers=AUTH).json()
assert got["suppressed"] == 1
assert next(f for f in got["findings"] if f["id"] == "1")["suppressed"]["reason"] == "test fixture", "reason is trimmed"
for bad in ({"status": "ignore", "reason": "x"}, {"status": "accepted", "reason": "   "}, {"status": "accepted"},
            {"status": "accepted", "reason": "x" * 501}, {"status": "accepted", "reason": "x", "expires_days": 0},
            {"status": "accepted", "reason": "x", "expires_days": 400}, {"status": "accepted", "reason": "x", "scan": 1},
            {"status": "accepted", "reason": "x", "target_url": "http://y"}):
    r = c.post(url(b), json=bad, headers=AUTH)
    assert r.status_code == 422, (bad, r.status_code)
assert c.post(url(b, "nope"), json=ok, headers=AUTH).status_code == 404
assert c.post(url(9999), json=ok, headers=AUTH).status_code == 404
assert c.delete(url(b, "nope"), headers=AUTH).status_code == 404

# 7. exports leave the suppressed finding out; JSON keeps it as an audit trail
r = c.get(f"/api/history/{b}/report.json", headers=AUTH).json()
assert sorted(f["id"] for f in r["findings"]) == ["2", "3"] and [f["id"] for f in r["suppressed"]] == ["1"]
assert r["suppressed"][0]["suppressed"]["status"] == "false_positive"
html = c.get(f"/api/history/{b}/report.html", headers=AUTH).text
assert "title-1" not in html and "title-2" in html and "1 more suppressed by the user" in html
sarif = c.get(f"/api/history/{b}/report.sarif", headers=AUTH).text
assert "title-1" not in sarif and "title-2" in sarif
diff = c.get(f"/api/history/{b}/diff?against={a}", headers=AUTH).json()
assert "1" not in [f["id"] for f in diff["unchanged"] + diff["new_findings"]] and diff["suppressed"] == 1

# 8. undo through the API brings it back everywhere
assert c.delete(url(b), headers=AUTH).status_code == 204
r = c.get(f"/api/history/{b}/report.json", headers=AUTH).json()
assert sorted(f["id"] for f in r["findings"]) == ["1", "2", "3"] and r["suppressed"] == []
assert c.get(f"/api/history/{b}", headers=AUTH).json()["suppressed"] == 0

print("ok")
