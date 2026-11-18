"""Linux/macOS paths without a Linux machine: os.name is switched to "posix" for a few calls, so the posix branches run.
This catches wrong branches and Windows-only names; it cannot prove a real Linux run (no GTK, no real ZAP)."""
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scanners.report_pdf as pdf
import tools.binpath as binpath
import tools.registry as reg
import tools.zap_tool as zap

posix = mock.patch.object(os, "name", "posix")
tmp = Path(tempfile.mkdtemp())


def spec(name):
    return next(t for t in reg.TOOLS if t.name == name)


# winget is Windows-only: elsewhere no command is guessed, pip tools keep theirs
assert reg.install_hint(spec("trivy"))["method"] == "winget"
with posix:
    assert reg.install_hint(spec("trivy")) == {"method": "manual", "url": ""}
    assert reg.install_hint(spec("semgrep"))["method"] == "pip"
    # ZAP present, Java missing: no winget Java offer on Linux
    reg.clear_cache()
    with mock.patch.object(reg, "find", return_value=None), mock.patch.object(reg, "_zap_bat", return_value="/usr/share/zaproxy/zap.sh"):
        z = reg.check_tool(spec("zap"))
    assert not z["installed"] and z["hint"] == {"method": "manual", "url": ""} and "Java" in z["purpose"], z
    reg.clear_cache()
    with mock.patch("os.path.isdir", return_value=False):
        assert reg._default_zap_dir() == "/usr/share/zaproxy"
    with mock.patch("os.path.isdir", side_effect=lambda d: d == "/opt/zaproxy"):
        assert reg._default_zap_dir() == "/opt/zaproxy"
    # JAVA_HOME/bin/java (no .exe)
    (tmp / "jdk" / "bin").mkdir(parents=True)
    (tmp / "jdk" / "bin" / "java").write_text("")
    reg.clear_cache()
    with mock.patch.dict(os.environ, {"JAVA_HOME": str(tmp / "jdk")}), \
            mock.patch.object(reg, "_run", return_value='openjdk version "21.0.4" 2024-07-16'):
        assert reg.find_java() == os.path.join(str(tmp / "jdk"), "bin", "java")
    reg.clear_cache()
    # user-level install dirs are searched when the PATH misses the tool
    (tmp / "bin").mkdir()
    (tmp / "bin" / "fakescan.exe").write_text("")        # .exe only so shutil.which also matches on this Windows machine
    with mock.patch.object(binpath, "_POSIX_DIRS", (str(tmp / "bin"),)):
        assert [c.lower() for c in binpath.candidates("fakescan")] == [str(tmp / "bin" / "fakescan.exe").lower()]   # Windows PATHEXT changes the case
    # browsers found by name
    with mock.patch("glob.glob", return_value=[]), mock.patch("shutil.which", side_effect=lambda n, **k: "/usr/bin/chromium" if n == "chromium" else None):
        assert pdf.find_browser() == "/usr/bin/chromium"
        with mock.patch("os.path.isfile", return_value=False):
            assert zap.headless_browser() == "chrome-headless"
    with mock.patch("shutil.which", side_effect=lambda n, **k: "/usr/bin/firefox" if n == "firefox" else None), \
            mock.patch("os.path.isfile", return_value=False):
        assert zap.headless_browser() == "firefox-headless"

# the PDF command uses a real file URL
seen = {}


def fake_run(cmd, **kw):
    seen["cmd"], seen["kw"] = cmd, kw
    out = next(a.split("=", 1)[1] for a in cmd if a.startswith("--print-to-pdf="))
    Path(out).write_bytes(b"%PDF" + b"x" * 200)
    return subprocess.CompletedProcess(cmd, 0, b"", b"")


with mock.patch.object(pdf, "find_browser", return_value="chrome"), mock.patch.object(pdf.subprocess, "run", fake_run):
    pdf.write_pdf([], str(tmp / "r.pdf"))
url = seen["cmd"][-1]
assert url.startswith("file:///") and url.endswith("/report.html") and "\\" not in url, url
assert (tmp / "r.pdf").stat().st_size > 100

# no bare Windows-only subprocess flag outside a Windows branch: it would raise AttributeError on Linux
bad = []
for folder in ("backend", "scanners", "tools"):
    for f in (ROOT / folder).rglob("*.py"):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"subprocess\.(CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP)", line) and "getattr" not in line \
                    and f.name != "events.py":
                bad.append(f"{f.relative_to(ROOT)}:{n}")
assert not bad, bad
ev = (ROOT / "scanners" / "events.py").read_text(encoding="utf-8")
assert ev.count('if os.name == "nt"') >= 1 and 'if os.name == "nt" \\' in ev      # kill_tree and run_cmd guard theirs
print("portable: ok")
