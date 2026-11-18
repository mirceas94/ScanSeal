"""Plan 9.3: CLI scan. Exit codes by severity, refusals by the consent gate, SARIF output, and the API entry point untouched."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
from backend.cli import main
from scanners.data_types import Finding, Severity

src = tempfile.mkdtemp()                    # a real folder: the gate validates the source path
OK = [{"tool": "semgrep", "status": "ok"}]


def fake(sev=(), tools=OK, state="complete", boom=None):
    def scan(config):
        if boom:
            raise boom
        return state, [Finding(id=f"F{i}", severity=Severity(s), title="t", scanner_name="x", rule_id="r") for i, s in enumerate(sev)], tools
    return scan


def code(args, scan):
    return main(["--source", src, *args], scan)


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

# the consent gate: nothing to scan, bad target, and a non-local active scan without --authorized never reach the scan
def never(config):
    raise AssertionError("scan must not start")
assert main([], never) == 2
assert main(["--target", "ftp://example.com"], never) == 2
assert main(["--target", "https://example.com", "--profile", "standard"], never) == 2, "active, not local, not authorized"
assert main(["--target", "https://example.com", "--profile", "standard", "--scope", "other.org", "--authorized"], never) == 2, "outside scope"
assert main(["--target", "https://example.com", "--profile", "quick"], fake()) == 0, "quick is passive"
assert main(["--target", "https://example.com", "--profile", "standard", "--authorized"], fake()) == 0

# SARIF: written for a finished scan, valid shape
out = Path(tempfile.mkdtemp()) / "out.sarif"
assert code(["--sarif", str(out)], fake(["High"])) == 1
doc = json.loads(out.read_text(encoding="utf-8"))
assert doc["version"] == "2.1.0" and len(doc["runs"][0]["results"]) == 1, doc
out.unlink()
assert code(["--sarif", str(out)], fake(state="cancelled")) == 2 and not out.exists(), "no file for an unfinished scan"

# the module entry point: scan goes to the CLI (exit 2 here: nothing to scan)
r = subprocess.run([sys.executable, "-m", "backend", "scan"], cwd=ROOT, capture_output=True, text=True, timeout=120)
assert r.returncode == 2 and "Nothing to scan" in r.stderr, (r.returncode, r.stderr)
assert "--fail-on" in subprocess.run([sys.executable, "-m", "backend", "scan", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120).stdout
assert "--port" in subprocess.run([sys.executable, "-m", "backend", "--help"], cwd=ROOT, capture_output=True, text=True, timeout=120).stdout, "no argument: still the API server"
print("ok")
