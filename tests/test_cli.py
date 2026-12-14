"""Plan 9.3 + PR3 (4.0-PR3): CLI scan parity, suppressions, --no-history, --auth-header-env, --repo + --sbom, enrichment, and scan lock."""
import gzip
import json
import os
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from backend import enrich
from backend.cli import main
from backend.scan_lock import ScanLock
from scanners import repo as repo_mod, sbom as sbom_mod
from scanners.data_types import Finding, Severity
from scanners.history import ScanHistory

src = tempfile.mkdtemp()                    # a real folder: the gate validates the source path
OK = [{"tool": "semgrep", "status": "ok"}]


def fake(sev=(), tools=OK, state="complete", boom=None, cves=(), evidence=""):
    def scan(config):
        if boom:
            raise boom
        return state, [
            Finding(
                id=f"F{i}",
                severity=Severity(s),
                title="t",
                scanner_name="x",
                rule_id="r",
                cve_ids=list(cves),
                evidence=evidence or None,
            )
            for i, s in enumerate(sev)
        ], tools
    return scan


def _lock():
    return f"Local\\ScanSeal.TestCli.{uuid.uuid4().hex}"


def code(args, scan, **kw):
    kw.setdefault("lock_name", _lock())
    kw.setdefault("history_db", Path(tempfile.mkdtemp()) / "empty.db")
    kw.setdefault("enrich_db", Path(tempfile.mkdtemp()) / "empty_enrich.db")
    return main(["--source", src, *args], scan, **kw)


# --- core exit codes and consent gate ---
assert code([], fake()) == 0, "clean scan"
assert code([], fake(["Medium"])) == 0, "below the default level (high)"
assert code([], fake(["High"])) == 1 and code([], fake(["Critical"])) == 1, "at or above high"
assert code(["--fail-on", "low"], fake(["Low"])) == 1 and code(["--fail-on", "critical"], fake(["High"])) == 0
assert code(["--fail-on", "none"], fake(["Critical"])) == 0, "none never fails on findings"

# a scan that did not finish, or a tool that did not run, is never a pass
assert code([], fake(boom=RuntimeError("x"))) == 2 and code([], fake(state="cancelled")) == 2
gap = [{"tool": "semgrep", "status": "ok"}, {"tool": "trivy", "status": "missing"}]
assert code([], fake(tools=gap)) == 2, "missing tool"
assert code([], fake(tools=[{"tool": "zap", "status": "failed"}])) == 2, "failed tool"
assert code(["--allow-missing"], fake(tools=gap)) == 0 and code(["--allow-missing"], fake(["High"], tools=gap)) == 1


def never(config):
    raise AssertionError("scan must not start")


assert main([], never, lock_name=_lock()) == 2
assert main(["--target", "ftp://example.com"], never, lock_name=_lock()) == 2
assert main(["--target", "https://example.com", "--profile", "standard"], never, lock_name=_lock()) == 2, "active, not local, not authorized"
assert main(["--target", "https://example.com", "--profile", "standard", "--scope", "other.org", "--authorized"], never, lock_name=_lock()) == 2, "outside scope"
assert main(["--target", "https://example.com", "--profile", "quick"], fake(), lock_name=_lock(), history_db=Path(tempfile.mkdtemp()) / "h.db") == 0, "quick is passive"
assert main(["--target", "https://example.com", "--profile", "standard", "--authorized"], fake(), lock_name=_lock(), history_db=Path(tempfile.mkdtemp()) / "h.db") == 0

# --- SARIF, JSON, HTML + cached EPSS/KEV enrichment (offline-safe) ---
tmp = Path(tempfile.mkdtemp())
edb = tmp / "enrich.db"
epss_csv = "#model_version:v2025.03.14,score_date:2026-12-01T00:00:00+0000\ncve,epss,percentile\nCVE-2024-9999,0.85,0.99\n"
kev_json = json.dumps({"catalogVersion": "2026.12.01", "vulnerabilities": [{"cveID": "CVE-2024-9999", "dateAdded": "2026-11-01"}]})
enrich.refresh(
    fetch_fn=lambda url: gzip.compress(epss_csv.encode()) if "epss" in url else kev_json.encode(),
    db=edb, min_epss=1, min_kev=1,
)

sarif_p, json_p, html_p = tmp / "out.sarif", tmp / "out.json", tmp / "out.html"
assert code(["--sarif", str(sarif_p), "--json", str(json_p), "--html", str(html_p)],
            fake(["High"], cves=["CVE-2024-9999"]), enrich_db=edb) == 1
doc = json.loads(sarif_p.read_text(encoding="utf-8"))
assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 1, doc
assert doc["runs"][0]["results"][0]["properties"]["epss"] == 0.85
assert doc["runs"][0]["results"][0]["properties"]["known-exploited"] is True
jdoc = json.loads(json_p.read_text(encoding="utf-8"))
assert jdoc["findings"][0]["epss"] == 0.85 and jdoc["findings"][0]["known_exploited"] is True
assert "CVE-2024-9999" in html_p.read_text(encoding="utf-8") and "EPSS" in html_p.read_text(encoding="utf-8")
sarif_p.unlink()
assert code(["--sarif", str(sarif_p)], fake(state="cancelled")) == 2 and not sarif_p.exists(), "no file for an unfinished scan"

# --- Suppressions: suppressed High finding does not fail by default, DOES fail with --ignore-suppressions ---
hdb = tmp / "sup.db"
h = ScanHistory(hdb)
sid = h.start_scan("", os.path.abspath(src), "quick")
h.finish_scan(sid, [Finding(id="F0", severity=Severity.HIGH, title="t").to_dict()], "complete")
assert h.suppress(sid, "F0", "false_positive", "known test fixture")
assert code([], fake(["High"]), history_db=hdb) == 0, "suppressed finding must not trigger exit 1"
assert code(["--ignore-suppressions"], fake(["High"]), history_db=hdb) == 1, "--ignore-suppressions enforces exit 1"

# --- --no-history leaves history.db untouched (not even created!) ---
no_hist_db = tmp / "untouched.db"
no_hist_src = tmp / "proj"
no_hist_src.mkdir()
(no_hist_src / "a.py").write_text("x = 1\n", encoding="utf-8")
rc = main(
    ["--source", str(no_hist_src), "--profile", "quick", "--disable", "bandit", "--allow-missing", "--no-history"],
    history_db=no_hist_db, enrich_db=edb, lock_name=_lock(),
)
assert rc == 0 and not no_hist_db.exists(), f"--no-history must not create history.db (rc={rc})"

# --- --auth-header-env passes header and scrubs secret from SARIF/JSON/HTML/stderr ---
secret = "cli-s3cr3t-token-554433"
env_var = "SCANSEAL_TEST_AUTH_HEADER"
os.environ[env_var] = f"Authorization: Bearer {secret}"
try:
    captured_cfg = []

    def check_cfg(cfg):
        captured_cfg.append(cfg)
        return "complete", [
            Finding(id="F0", severity=Severity.LOW, title=f"echo {secret}", evidence=f"curl -H 'Authorization: Bearer {secret}'")
        ], OK

    s2, j2, h2 = tmp / "s2.sarif", tmp / "j2.json", tmp / "h2.html"
    rc = main(
        ["--target", "http://127.0.0.1:8766", "--profile", "quick", "--auth-header-env", env_var,
         "--sarif", str(s2), "--json", str(j2), "--html", str(h2)],
        check_cfg, history_db=tmp / "none.db", enrich_db=edb, lock_name=_lock(),
    )
    assert rc == 0 and captured_cfg[0].auth.header == f"Authorization: Bearer {secret}"
    for p in (s2, j2, h2):
        assert secret not in p.read_text(encoding="utf-8"), f"secret leaked into {p}"
finally:
    os.environ.pop(env_var, None)

# missing env var -> exit 2
assert main(["--target", "http://127.0.0.1:8766", "--auth-header-env", "SCANSEAL_MISSING_VAR_XYZ"], never, lock_name=_lock()) == 2

# --- --enable / --disable / --licenses / --api-spec / --graphql-url / --shallow ---
seen_flags = []
rc = main(
    ["--source", src, "--target", "http://127.0.0.1:8766", "--profile", "quick", "--licenses",
     "--enable", "nuclei", "--disable", "bandit", "--graphql-url", "http://127.0.0.1:8766/graphql"],
    lambda cfg: (seen_flags.append(cfg), ("complete", [], OK))[1],
    history_db=tmp / "none.db", enrich_db=edb, lock_name=_lock(),
)
assert rc == 0 and seen_flags[0].licenses is True and seen_flags[0].tools == {"nuclei": True, "bandit": False}
assert seen_flags[0].graphql_url == "http://127.0.0.1:8766/graphql"
# --sbom without --source or --repo -> exit 2
assert main(["--target", "http://127.0.0.1:8766", "--sbom", str(tmp / "x.cdx.json")], never, lock_name=_lock()) == 2

# --- --repo + --sbom writes valid CycloneDX JSON BEFORE temp clone deletion ---
sbom_out = tmp / "repo.cdx.json"
clone_dir_holder = []


def fake_clone(url, ctx, shallow=False):
    d = Path(tempfile.mkdtemp(prefix="sa-fake-repo-"))
    (d / "app.py").write_text("print('ok')\n", encoding="utf-8")
    clone_dir_holder.append(d)
    return d


def fake_write_sbom(source_path, out_path, ctx=None, timeout=600):
    assert os.path.isdir(source_path), "temp clone must still exist when SBOM is written!"
    Path(out_path).write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}), encoding="utf-8")


with mock.patch.object(repo_mod, "clone", fake_clone), \
     mock.patch.object(sbom_mod, "write_sbom", fake_write_sbom), \
     mock.patch("tools.binpath.which", lambda n: "git.exe" if n == "git" else None):
    rc = main(
        ["--repo", "https://github.com/octocat/hello-world", "--shallow", "--profile", "quick",
         "--disable", "bandit", "--allow-missing", "--no-history", "--sbom", str(sbom_out)],
        history_db=tmp / "repo.db", enrich_db=edb, lock_name=_lock(),
    )
assert rc == 0, f"--repo + --sbom failed with rc={rc}"
assert sbom_out.is_file() and json.loads(sbom_out.read_text())["bomFormat"] == "CycloneDX"
assert clone_dir_holder and not clone_dir_holder[0].exists(), "temp clone must be deleted after SBOM export"

# --- Cross-process lock held -> exit code 2 cleanly ---
busy_lock = _lock()
with ScanLock(name=busy_lock):
    assert main(["--source", src], fake(), lock_name=busy_lock, history_db=tmp / "none.db") == 2

# --- Entry points: `python -m backend scan` & `packaging/cli_entry.py` ---
r = subprocess.run([sys.executable, "-m", "backend", "scan"], cwd=ROOT, capture_output=True, text=True, timeout=120)
assert r.returncode == 2 and "Nothing to scan" in r.stderr, (r.returncode, r.stderr)
assert "--fail-on" in subprocess.run([sys.executable, "-m", "backend", "scan", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120).stdout
assert "--port" in subprocess.run([sys.executable, "-m", "backend", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120).stdout, "no argument: still the API server"
r_entry = subprocess.run([sys.executable, os.path.join(ROOT, "packaging", "cli_entry.py"), "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120)
assert r_entry.returncode == 0 and "--auth-header-env" in r_entry.stdout and "--sbom" in r_entry.stdout, r_entry.stdout
r_ver = subprocess.run([sys.executable, os.path.join(ROOT, "packaging", "cli_entry.py"), "--version"], cwd=ROOT, capture_output=True, text=True, timeout=120)
assert r_ver.returncode == 0 and "ScanSeal" in r_ver.stdout, (r_ver.returncode, r_ver.stdout)
print("ok")
