"""Fixes from the 6.5 security review. The scanned folder is untrusted: no tool may be looked up in it, no tool may
load its config or run a program its .git/config names, and the token-free UI route must only touch files of the UI."""
import asyncio
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# --- tool lookup: a hit in the current folder (Windows returns it as a relative path) is never used ---
import tools.binpath as bp

with mock.patch.object(bp.shutil, "which", lambda n, **k: os.path.join(".", "trivy.BAT")), \
     mock.patch.object(bp.glob, "glob", lambda p: []):
    assert bp.which("trivy") is None

# --- every tool process: git settings that win over the scanned folder's .git/config ---
from scanners.events import child_env, run_cmd
from scanners.sast_scanner import GITLEAKS_LOG_OPTS

env = child_env()
cfg = {env[f"GIT_CONFIG_KEY_{i}"]: env[f"GIT_CONFIG_VALUE_{i}"] for i in range(int(env["GIT_CONFIG_COUNT"]))}
assert cfg == {"core.fsmonitor": "false", "log.showSignature": "false", "safe.bareRepository": "explicit"}, cfg
assert env["NoDefaultCurrentDirectoryInExePath"] == "1"
r = run_cmd([sys.executable, "-c", "import os; print(os.environ['GIT_CONFIG_KEY_0'])"])
assert r.stdout.strip() == "core.fsmonitor", r
for opt in ("--all", "--no-textconv", "--no-ext-diff", "--no-show-signature"):
    assert opt in GITLEAKS_LOG_OPTS.split()

# --- Checkov: a folder with its own config file (it can load Python from the folder) is refused, and says so ---
from tools.adapters import ToolError
from tools.adapters.checkov import CheckovAdapter

with tempfile.TemporaryDirectory() as d:
    assert CheckovAdapter().build_cmd("checkov", d, d)[0] == "checkov"
    Path(d, ".checkov.yml").write_text("external-checks-dir: [x]\n")
    try:
        CheckovAdapter().build_cmd("checkov", d, d)
        raise AssertionError("a folder with .checkov.yml must not be scanned")
    except ToolError as e:
        assert ".checkov.yml" in str(e)

# --- dependency scan: the process stays out of the scanned folder; pip-audit never resolves; mvn never runs ---
import scanners.dependency_scanner as ds

calls = []


async def fake_run(cmd, ctx, timeout=0, cwd=None):
    calls.append((cmd, cwd, os.getcwd()))
    return subprocess.CompletedProcess(cmd, 0, '{"dependencies": [], "vulnerabilities": {}}', "")

with tempfile.TemporaryDirectory() as d:
    for name, body in (("requirements.txt", "flask==0.1\n"), ("package.json", "{}"), ("pom.xml", "<project/>")):
        Path(d, name).write_text(body)
    here, root = os.getcwd(), os.path.abspath(d)
    trivy = mock.MagicMock()
    trivy.return_value.is_installed.return_value = False
    with mock.patch.object(ds, "TrivyScanner", trivy), mock.patch.object(ds, "which", lambda n: os.path.join(here, n)), \
         mock.patch.object(ds, "arun_cmd", fake_run):
        asyncio.run(ds.DependencyScanner().scan(d))
    assert trivy.call_args.args[0] == root, trivy.call_args
    assert os.getcwd() == here and all(c[1] == root and c[2] == here for c in calls), calls
    assert [os.path.basename(c[0][0]) for c in calls] == ["npm", "pip-audit"], calls
    pip = calls[1][0]
    assert "--no-deps" in pip and "--disable-pip" in pip and pip[pip.index("-r") + 1] == os.path.join(root, "requirements.txt")

# --- UI route (no token needed): only plain relative names reach the disk ---
from fastapi.testclient import TestClient

from backend.server import create_app

tmp = Path(tempfile.mkdtemp()).resolve()
dist = tmp / "dist"
(dist / "assets").mkdir(parents=True)
(dist / "index.html").write_text("<!doctype html><html><head></head><body>app</body></html>", encoding="utf-8")
(dist / "assets" / "a.js").write_text("console.log(1)", encoding="utf-8")
c = TestClient(create_app("t" * 24, history_db=tmp / "h.db", ui_dir=dist), base_url="http://127.0.0.1")
touched, real = [], Path.resolve


def spy(self, *a, **k):
    touched.append(str(self))
    return real(self, *a, **k)

with mock.patch.object(Path, "resolve", spy):
    for url in ("/%5C%5Cevil.invalid%5Cshare%5Cx", "/%2F%2Fevil.invalid/share/x", "/C:/Windows/win.ini",
                "/assets/%2E%2E/%2E%2E/secret.txt", "/assets/a.js:stream"):
        r = c.get(url)
        assert r.status_code == 200 and "app" in r.text, (url, r.status_code)
    assert all(t.startswith(str(dist)) and ".." not in t for t in touched), touched
    assert c.get("/assets/a.js").text == "console.log(1)"
print("ok")
