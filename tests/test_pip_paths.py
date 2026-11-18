"""Every pip-installed tool must be findable in both pip script folders: a --user install lands in %APPDATA%, which is
not on PATH, so without these patterns the app would say Missing right after the installer put the tool there."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tools.binpath import _EXTRA
from tools.registry import TOOLS

missing = []
for t in TOOLS:
    if not t.pip:
        continue
    pats = _EXTRA.get(t.exe, [])
    for folder in (r"%LOCALAPPDATA%\Programs\Python\Python3*\Scripts", r"%APPDATA%\Python\Python3*\Scripts"):
        if f"{folder}\\{t.exe}.exe" not in pats:
            missing.append(f"{t.name}: {folder}")
assert not missing, missing
assert sum(1 for t in TOOLS if t.pip) >= 6     # semgrep, pip-audit, sqlmap, bandit, sslyze, checkov
# plan 10.7: the installed app keeps each pip tool in {app}\pytools\<name>; that copy is found first, a dev run never looks
import os, tempfile
from tools import binpath
assert all(t.pip == t.name == t.exe for t in TOOLS if t.pip), "pytools/<pip id>/Scripts/<exe>: one name for all three"
app = tempfile.mkdtemp()


def venv(name, launcher, home=sys.base_prefix):
    """A fake venv: pyvenv.cfg names the Python it was made from, as `python -m venv` writes it."""
    root = os.path.join(app, "pytools", name)
    os.makedirs(os.path.join(root, "Scripts"))
    with open(os.path.join(root, "pyvenv.cfg"), "w") as f:
        f.writelines([f"home = {home}", os.linesep, "include-system-site-packages = false", os.linesep])
    path = os.path.join(root, "Scripts", launcher)
    open(path, "w").close()
    return path


exe = venv("bandit", "bandit.exe" if os.name == "nt" else "bandit")
binpath.APP_DIR = None
assert exe not in binpath.candidates("bandit"), "no install folder: pytools is not looked at"
binpath.APP_DIR = app
assert binpath.candidates("bandit")[0] == exe and binpath.which("bandit") == exe
assert binpath.pytools_exe("semgrep") is None, "no venv made for it: nothing"
gone = venv("sqlmap", "sqlmap.exe" if os.name == "nt" else "sqlmap", home=os.path.join(app, "uninstalled-python"))
assert binpath.pytools_exe("sqlmap") is None, "its Python was uninstalled: missing, so the installer makes it again"
if os.name == "nt":                                       # checkov's launcher is checkov.cmd
    assert binpath.pytools_exe("checkov") is None
    ck = venv("checkov", "checkov.cmd")
    assert binpath.pytools_exe("checkov") == ck
    # checkov.cmd runs the first `python` on PATH; in a venv the script must run on the venv's own python
    assert binpath.launch(ck) == [ck], "no python.exe or script beside it: run the .cmd as it is"
    ck_dir = os.path.dirname(ck)
    open(os.path.join(ck_dir, "python.exe"), "w").close()
    open(os.path.join(ck_dir, "checkov"), "w").close()
    assert binpath.launch(ck) == [os.path.join(ck_dir, "python.exe"), os.path.join(ck_dir, "checkov")]
    assert binpath.launch(exe) == [exe], "an .exe launcher runs as it is"
# plan 10.8: a venv whose Python is gone is flagged, so the Tools screen can say "run the installer again"
assert binpath.venv_broken("sqlmap") and not binpath.venv_broken("bandit") and not binpath.venv_broken("semgrep")
from tools import registry
real = registry._detect
registry._detect = lambda spec: (None, "")
try:
    assert registry.check_tool(registry.BY_NAME["sqlmap"])["venv_broken"] is True
    assert registry.check_tool(registry.BY_NAME["bandit"])["venv_broken"] is False
    assert registry.check_tool(registry.BY_NAME["trivy"])["venv_broken"] is False, "not a pip tool"
finally:
    registry._detect = real
binpath.APP_DIR = None
assert not binpath.venv_broken("sqlmap"), "no install folder: nothing to repair"
print("pip paths: ok")
