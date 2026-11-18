"""Plan 10.15: the installer waits for each command without freezing its window (packaging/wait_code.pas). Compiles
packaging/wait_check.iss with Inno Setup and runs it: exit codes come back, a quoted program and a % in the command work,
a missing program fails. Skipped where Inno Setup is not installed (CI)."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
candidates = [Path(os.environ.get(v, "")) / "Inno Setup 6" / "ISCC.exe" for v in ("ProgramFiles(x86)", "ProgramFiles")]
candidates.insert(0, Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe")
iscc = next((p for p in candidates if p.is_file()), None)
if sys.platform != "win32" or iscc is None:
    print("skipped: no Inno Setup")
    raise SystemExit(0)

tmp = Path(tempfile.mkdtemp())
r = subprocess.run([str(iscc), "/Q", f"/O{tmp}", str(ROOT / "packaging" / "wait_check.iss")], capture_output=True, text=True)
assert r.returncode == 0, r.stdout + r.stderr
out = tmp / "result.txt"
subprocess.run([str(tmp / "wait_check.exe"), "/VERYSILENT", "/SUPPRESSMSGBOXES", f"/OUT={out}", f"/PY={sys.executable}"], timeout=120)
got = dict(line.split("=", 1) for line in out.read_text().splitlines() if "=" in line)
assert got == {"exit3": "3", "exit7": "7", "quoted5": "5", "redirect0": "0", "pctrc": "0", "pcttext": "100%", "missing": "1", "slow0": "0", "pyver": "0", "elev": "3,1,0,-1,4"}, got
print("ok")
