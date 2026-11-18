"""Plan 9.11: EPSS and CISA KEV enrichment. Fixed hosts only, bad feeds keep the old cache, no data means no keys,
and the data reaches the API, the HTML report and the SARIF export when a scan is read."""
import gzip
import io
import json
import os
import sys
import tempfile
import urllib.error
import urllib.request
from email.message import Message
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend import enrich
from backend.server import create_app
from scanners.history import ScanHistory

tmp = Path(tempfile.mkdtemp())
DB = tmp / "enrich.db"


def epss_gz(rows, date="2026-11-17"):
    text = f"#model_version:v1,score_date:{date}T12:00:00Z\ncve,epss,percentile\n" + "".join(f"{c},{s},{p}\n" for c, s, p in rows)
    return gzip.compress(text.encode())


def kev_json(ids, version="2026.11.13"):
    return json.dumps({"catalogVersion": version, "vulnerabilities": [{"cveID": c, "dateAdded": "2024-03-01", "notes": "<script>x</script>"} for c in ids]}).encode()


EPSS = epss_gz([("CVE-2021-44228", 0.97, 0.999), ("CVE-2019-0001", 0.02, 0.4), ("CVE-2020-0001", 0.5, 0.9)])
KEV = kev_json(["CVE-2021-44228", "CVE-2017-0144"])
asked = []


def good(url):
    asked.append(url)
    return EPSS if url == enrich.EPSS_URL else KEV


# --- before any download: no keys, no error, no file touched
f0 = [{"id": "a", "cve_ids": ["CVE-2021-44228"]}]
assert enrich.apply(f0, DB) == {"epss_date": None, "kev_version": None} and f0 == [{"id": "a", "cve_ids": ["CVE-2021-44228"]}]
assert enrich.status(DB) == {"epss": None, "kev": None} and not DB.exists()

# --- refresh: both feeds, only the two fixed urls
r = enrich.refresh(good, DB, min_epss=3, min_kev=2)
assert r["errors"] == {} and r["epss"]["date"] == "2026-11-17" and r["epss"]["rows"] == 3 and r["kev"]["version"] == "2026.11.13", r
assert asked == [enrich.EPSS_URL, enrich.KEV_URL], asked
try:
    enrich.fetch("https://evil.example/epss.gz")
    raise SystemExit("FAIL: unknown host")
except ValueError:
    pass

# --- apply: known CVE gets both, unknown gets neither, no CVE untouched, several CVEs take the highest EPSS, lower case ids work
fs = [{"id": "log4j", "cve_ids": ["CVE-2021-44228"]}, {"id": "unknown", "cve_ids": ["CVE-2099-0001"]}, {"id": "nocve"}, {"id": "bad", "cve_ids": ["not-a-cve", 5]},
      {"id": "two", "cve_ids": ["CVE-2019-0001", "cve-2020-0001"]}, {"id": "kevonly", "cve_ids": ["CVE-2017-0144"]}]
stamps = enrich.apply(fs, DB)
by = {f["id"]: f for f in fs}
assert stamps == {"epss_date": "2026-11-17", "kev_version": "2026.11.13"}
assert by["log4j"]["epss"] == 0.97 and by["log4j"]["epss_percentile"] == 0.999 and by["log4j"]["known_exploited"] is True and by["log4j"]["kev_added"] == "2024-03-01"
assert not ({"epss", "known_exploited"} & set(by["unknown"])) and by["nocve"] == {"id": "nocve"} and not ({"epss"} & set(by["bad"]))
assert by["two"]["epss"] == 0.5 and "known_exploited" not in by["two"], by["two"]
assert "epss" not in by["kevonly"] and by["kevonly"]["known_exploited"] is True

# --- a bad download of one feed keeps its old cache and does not touch the other; each bad shape is refused
def only(url_bad, data):
    return lambda url: data if url == url_bad else good(url)
html = b"<html>rate limited</html>"
for name, bad_url, data in (("html as epss", enrich.EPSS_URL, html), ("truncated gz", enrich.EPSS_URL, EPSS[:-15]), ("wrong header", enrich.EPSS_URL, gzip.compress(b"x,y\n1,2\n")),
                            ("score above 1", enrich.EPSS_URL, epss_gz([("CVE-2021-44228", 7, 0.1)] * 3)), ("html as kev", enrich.KEV_URL, html),
                            ("kev without list", enrich.KEV_URL, b'{"a": 1}'), ("too few kev", enrich.KEV_URL, kev_json(["CVE-2017-0144"]))):
    r = enrich.refresh(only(bad_url, data), DB, min_epss=3, min_kev=2)
    key = "epss" if bad_url == enrich.EPSS_URL else "kev"
    assert key in r["errors"] and len(r["errors"]) == 1, (name, r["errors"])
    assert r["epss"]["rows"] == 3 and r["kev"]["version"] == "2026.11.13", name       # old cache kept
def boom(url):
    raise OSError("offline")
r = enrich.refresh(boom, DB, min_epss=3, min_kev=2)
assert set(r["errors"]) == {"epss", "kev"} and r["epss"]["rows"] == 3, "offline: both kept"
assert "OSError: offline" in r["errors"]["epss"], "the message says why, not only that it failed"
def timeout(url):
    raise TimeoutError()
assert "(TimeoutError)" in enrich.refresh(timeout, DB, min_epss=3, min_kev=2)["errors"]["epss"]
import urllib.error
def blocked(url):
    raise urllib.error.URLError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
assert "URLError: [SSL: CERTIFICATE_VERIFY_FAILED]" in enrich.refresh(blocked, DB, min_epss=3, min_kev=2)["errors"]["kev"]
f1 = [{"id": "x", "cve_ids": ["CVE-2021-44228"]}]
enrich.apply(f1, DB)
assert f1[0]["known_exploited"] is True, "old cache still serves"

# --- a damaged cache file changes nothing and raises nothing
bad_db = tmp / "bad.db"
bad_db.write_bytes(b"this is not sqlite" * 50)
f2 = [{"id": "x", "cve_ids": ["CVE-2021-44228"]}]
assert enrich.apply(f2, bad_db) == {"epss_date": None, "kev_version": None} and f2 == [{"id": "x", "cve_ids": ["CVE-2021-44228"]}]
assert enrich.status(bad_db) == {"epss": None, "kev": None}

# --- redirects: same host over https only (EPSS answers with a dated file), anything else refused
h = enrich._SameHost()
req = urllib.request.Request(enrich.EPSS_URL)
ok = h.redirect_request(req, io.BytesIO(), 302, "Found", Message(), "epss_scores-2026-11-17.csv.gz")
assert ok.full_url == "https://epss.empiricalsecurity.com/epss_scores-2026-11-17.csv.gz", ok.full_url
for target in ("https://evil.example/x", "http://epss.empiricalsecurity.com/x", "https://epss.empiricalsecurity.com.evil.example/x"):
    try:
        h.redirect_request(req, io.BytesIO(), 302, "Found", Message(), target)
        raise SystemExit(f"FAIL: redirect to {target}")
    except urllib.error.URLError:
        pass

# --- a refresh already running is refused, not queued
enrich._refreshing.acquire()
try:
    enrich.refresh(good, DB)
    raise SystemExit("FAIL: busy")
except RuntimeError:
    pass
finally:
    enrich._refreshing.release()

# --- through the API: GET history, reports, status and refresh routes
TOKEN, H = "t" * 24, {"Authorization": "Bearer " + "t" * 24}
hist = tmp / "h.db"
sh = ScanHistory(hist)
sid = sh.start_scan("", "C:\\src", "quick")
sh.finish_scan(sid, [
    {"id": "SA-1", "severity": "High", "title": "Vulnerable dependency log4j", "cve_ids": ["CVE-2021-44228"], "cvss_score": 10.0, "tool_source": ["trivy"], "scanner_name": "dependency"},
    {"id": "SA-2", "severity": "High", "title": "Hardcoded secret", "scanner_name": "sast"}], "complete", tools=[])
real_db = enrich.DB
enrich.DB = tmp / "api.db"
try:
    c = TestClient(create_app(TOKEN, history_db=hist), base_url="http://127.0.0.1")
    assert c.get("/api/enrichment").status_code == 401
    assert c.get("/api/enrichment", headers=H).json() == {"epss": None, "kev": None}
    s = c.get(f"/api/history/{sid}", headers=H).json()
    assert s["enrichment"] == {"epss_date": None, "kev_version": None} and "epss" not in s["findings"][0] and "epss" not in s["findings"][1], "no data yet"
    enrich.refresh(good, enrich.DB, min_epss=3, min_kev=2)
    assert c.get("/api/enrichment", headers=H).json()["kev"]["version"] == "2026.11.13"
    s = c.get(f"/api/history/{sid}", headers=H).json()
    by = {f["id"]: f for f in s["findings"]}
    assert by["SA-1"]["epss"] == 0.97 and by["SA-1"]["known_exploited"] is True and "epss" not in by["SA-2"], by
    assert s["enrichment"]["epss_date"] == "2026-11-17"
    stored = sh.get_scan(sid)["findings"]
    assert all("epss" not in f and "known_exploited" not in f for f in stored), "never written to history"
    sarif = c.get(f"/api/history/{sid}/report.sarif", headers=H).json()
    props = [r["properties"] for r in sarif["runs"][0]["results"] if r["properties"].get("known-exploited")]
    assert len(props) == 1 and props[0]["epss"] == 0.97, sarif["runs"][0]["results"]
    page = c.get(f"/api/history/{sid}/report.html", headers=H).text
    assert "Known exploited (CISA KEV, added 2024-03-01)" in page and "EPSS 97.0%" in page and "Exploitation data: EPSS scores of 2026-11-17" in page
    assert "<script>x</script>" not in page and page.index("Vulnerable dependency log4j") < page.index("Hardcoded secret"), "known exploited first inside a severity"
    assert c.get(f"/api/history/{sid}/report.json", headers=H).json()["findings"][0]["epss"] == 0.97
    # refresh route: busy maps to 409; a good answer passes through; nothing else is reached
    real_refresh = enrich.refresh
    enrich.refresh = lambda *a, **k: (_ for _ in ()).throw(RuntimeError("busy"))
    assert c.post("/api/enrichment/refresh", headers=H).status_code == 409
    enrich.refresh = lambda *a, **k: {"epss": None, "kev": None, "errors": {}}
    assert c.post("/api/enrichment/refresh", headers=H).json()["errors"] == {}
    enrich.refresh = real_refresh
    assert c.get("/api/enrichment/refresh", headers=H).status_code in (404, 405), "GET must not download anything"
finally:
    enrich.DB = real_db
print("ok")
