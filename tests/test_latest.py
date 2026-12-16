"""Plan 9.4: latest-version lookup. Fixed public URLs only, nothing fetched until asked, safe against bad answers."""
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend import latest
from backend.server import create_app

# URLs: only api.github.com and pypi.org, built from fixed names, never from a request
assert latest.source_url("trivy") == "https://api.github.com/repos/aquasecurity/trivy/releases/latest"
assert latest.source_url("zap") == "https://api.github.com/repos/zaproxy/zaproxy/releases/latest"
assert latest.source_url("semgrep") == "https://pypi.org/pypi/semgrep/json"
assert latest.source_url("sslyze") == "https://pypi.org/pypi/sslyze/json"
assert latest.source_url("mcp-scanner") == "https://pypi.org/pypi/cisco-ai-mcp-scanner/json"
assert latest.source_url("guarddog") is None and latest.source_url("skillspector") is None
assert latest.source_url("nmap") is None and latest.source_url("npm") is None and latest.source_url("not-a-tool") is None
try:
    latest.fetch("http://evil.example/x")
    raise SystemExit("FAIL: an unknown host must be refused")
except ValueError:
    pass

# PyPI lists every release in one answer: Checkov's is about 6 MB and was cut off at 1 MB, so it never got a tag
assert latest.MAX_BYTES >= 20_000_000

# version comparison tolerates prefixes and suffixes
vt = latest.version_tuple
assert vt("v0.77.0") == (0, 77, 0) and vt("Version: 0.76.2") == (0, 76, 2) and vt("2.16.1-rc1") == (2, 16, 1) and vt("") is None and vt("dev") is None

# check(): outdated / current / cannot tell, one bad answer does not break the rest
answers = {
    latest.source_url("trivy"): json.dumps({"tag_name": "v0.80.0"}).encode(),
    latest.source_url("semgrep"): json.dumps({"info": {"version": "1.0.0"}}).encode(),
    latest.source_url("gitleaks"): b"not json",
}
asked = []
def get(url):
    asked.append(url)
    if url not in answers:
        raise OSError("offline")
    return answers[url]
real = latest.health_check
latest.health_check = lambda: [
    {"name": "trivy", "installed": True, "version": "0.76.2"},
    {"name": "semgrep", "installed": True, "version": "1.0.0"},
    {"name": "gitleaks", "installed": True, "version": "8.1.0"},
    {"name": "grype", "installed": True, "version": ""},
    {"name": "nmap", "installed": True, "version": "7.9"},         # no feed: not asked
    {"name": "syft", "installed": False, "version": ""},           # not installed: not asked
]
rows = {r["name"]: r for r in latest.check(get)}
assert set(rows) == {"trivy", "semgrep", "gitleaks", "grype"}, rows
assert rows["trivy"]["outdated"] is True and rows["trivy"]["latest"] == "v0.80.0"
assert rows["semgrep"]["outdated"] is False
assert rows["gitleaks"]["latest"] is None and rows["gitleaks"]["outdated"] is None, "bad JSON: unknown"
assert rows["grype"]["outdated"] is None, "no installed version or no answer: no claim"
assert not any("nmap" in u or "syft" in u for u in asked)

# a winget tool is outdated only when winget agrees; a pip tool never asks winget
answers[latest.source_url("grype")] = json.dumps({"tag_name": "v9.0.0"}).encode()
latest.health_check = lambda: [
    {"name": "trivy", "installed": True, "version": "0.76.2"},      # GitHub says newer, winget says nothing
    {"name": "grype", "installed": True, "version": "1.0.0"},       # GitHub says newer, winget agrees
    {"name": "semgrep", "installed": True, "version": "0.1.0"},     # pip: winget is never asked
]
asked_winget = []
def winget_nothing(pkg):
    asked_winget.append(pkg)
    return pkg == "AquaSecurity.Trivy"
rows = {r["name"]: r for r in latest.check(get, winget_nothing)}
assert rows["trivy"]["outdated"] is False and rows["grype"]["outdated"] is True and rows["semgrep"]["outdated"] is True, rows
assert sorted(asked_winget) == ["Anchore.Grype", "AquaSecurity.Trivy"], asked_winget
assert latest.winget_has_nothing("bad id; calc") is False, "an id with odd characters is never passed to winget"

# a downloaded tool carries the version this app ships: Update is offered only when that is newer than what is installed
answers[latest.source_url("trufflehog")] = json.dumps({"tag_name": "v3.99.9"}).encode()
pin = latest.version_tuple(latest.DOWNLOADS["trufflehog"].url.split("/releases/download/", 1)[-1])
for have, newer in (("3.0.0", True), (".".join(map(str, pin)), False)):
    latest.health_check = lambda have=have: [{"name": "trufflehog", "installed": True, "version": have}]
    row = latest.check(get)[0]
    assert row["pinned"] == ".".join(map(str, pin)) and row["pinned_newer"] is newer, row
latest.health_check = lambda: [{"name": "trivy", "installed": True, "version": "0.1.0"}]
assert "pinned" not in latest.check(get)[0], "only download tools carry a pinned version"

# route: needs the token, and fetches nothing until called
TOKEN = "t" * 24
c = TestClient(create_app(TOKEN, history_db=Path(tempfile.mkdtemp()) / "h.db"), base_url="http://127.0.0.1")
assert c.post("/api/tools/latest").status_code == 401
assert c.get("/api/tools/latest", headers={"Authorization": f"Bearer {TOKEN}"}).status_code in (404, 405), "GET must not trigger a lookup"
latest.check = lambda get=None, winget_nothing=None: [{"name": "trivy"}]
assert c.post("/api/tools/latest", headers={"Authorization": f"Bearer {TOKEN}"}).json() == [{"name": "trivy"}]
latest.health_check = real
print("ok")
