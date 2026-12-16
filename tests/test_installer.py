"""winget install endpoint: the command comes from the registry, never from the request; one at a time; failures are shown."""
import os
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.installer import InstallError, Installer, targets
from backend.server import create_app
from tools.registry import JAVA_WINGET, TOOLS

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
tmp = Path(tempfile.mkdtemp())
calls, gate, code = [], threading.Event(), [0]


def runner(cmd):
    calls.append(cmd)
    gate.wait(5)
    return subprocess.CompletedProcess(cmd, code[0], "Found Trivy\n  ██████ 50%\nSuccessfully installed\n", "")


def client(inst):
    return TestClient(create_app(TOKEN, history_db=tmp / "h.db", installer=inst), base_url="http://127.0.0.1")


def wait_for(c, states):
    for _ in range(100):
        s = c.get("/api/tools/install", headers=AUTH).json()
        if s["state"] in states:
            return s
        time.sleep(0.05)
    raise AssertionError(s)


inst = Installer(runner=runner, winget_path=lambda n: r"C:\winget\winget.exe")
c = client(inst)
assert c.post("/api/tools/trivy/install").status_code == 401                       # needs the token like every API route
assert c.get("/api/tools/install", headers=AUTH).json() == {"state": "idle"}
assert c.post("/api/tools/not-a-tool/install", headers=AUTH).status_code == 404
assert c.post("/api/tools/semgrep/install", headers=AUTH).status_code == 404       # pip tool: no winget id, nothing to run
assert c.post("/api/tools/trivy/install", json={"id": "Evil.Package", "cmd": "calc"}, headers=AUTH).status_code == 202
assert wait_for(c, {"running"})["tool"] == "trivy"
assert c.post("/api/tools/nmap/install", headers=AUTH).status_code == 409           # one at a time
gate.set()
s = wait_for(c, {"done", "failed"})
assert s["state"] == "done" and s["returncode"] == 0 and "Successfully installed" in s["output"], s
assert "█" not in s["output"] and "50%" not in s["output"]                          # progress bars are dropped
trivy = next(t.winget for t in TOOLS if t.name == "trivy")
assert calls == [[r"C:\winget\winget.exe", "install", "--id", trivy, "--exact", "--accept-package-agreements", "--accept-source-agreements", "--silent", "--disable-interactivity"]], calls   # body ignored; silent: no installer window

# a failing installer is reported with its output, and a new install can start after it
code[0] = 1
assert c.post("/api/tools/java/install", headers=AUTH).status_code == 202
s = wait_for(c, {"failed"})
assert s["returncode"] == 1 and calls[-1][3] == JAVA_WINGET

# a runner that crashes does not leave the state stuck on "running"
def boom(cmd):
    raise OSError("no such file")
c2 = client(Installer(runner=boom, winget_path=lambda n: "winget"))
assert c2.post("/api/tools/trivy/install", headers=AUTH).status_code == 202
s = wait_for(c2, {"failed"})
assert "Could not run winget" in s["output"]

# no winget on this computer: say so, run nothing
c3 = client(Installer(runner=runner, winget_path=lambda n: None))
r = c3.post("/api/tools/trivy/install", headers=AUTH)
assert r.status_code == 409 and "winget" in r.json()["detail"]
assert len(calls) == 2                                                              # nothing new was run

# install several (first-run setup): one after another, a failure does not stop the rest, per-tool state is reported
seen, fail_on = [], {"nmap"}
def runner_many(cmd):
    seen.append(cmd[3])
    return subprocess.CompletedProcess(cmd, 1 if cmd[3] == next(t.winget for t in TOOLS if t.name in fail_on) else 0, "ok\n", "")
c4 = client(Installer(runner=runner_many, winget_path=lambda n: "winget"))
many = lambda body: c4.post("/api/tools/install", json=body, headers=AUTH)
assert c4.post("/api/tools/install", json={"tools": ["trivy"]}).status_code == 401
assert many({"tools": []}).status_code == 422 and many({"tools": ["trivy"], "x": 1}).status_code == 422
assert many({"tools": ["trivy", "semgrep"]}).status_code == 404 and seen == [], "one unknown name: nothing runs"
r = many({"tools": ["trivy", "nmap", "trivy", "java"]})
assert r.status_code == 202 and [q["tool"] for q in r.json()["queue"]] == ["trivy", "nmap", "java"], r.json()   # no duplicates
s = wait_for(c4, {"done", "failed"})
assert s["state"] == "failed" and [(q["tool"], q["state"]) for q in s["queue"]] == [("trivy", "done"), ("nmap", "failed"), ("java", "done")], s
assert seen == [targets()[n] for n in ("trivy", "nmap", "java")], "all three ran, in order, after the failure"
assert many({"tools": ["trivy"]}).status_code == 202                                # a new run can start after the old one ended
wait_for(c4, {"done"})
c5 = client(Installer(runner=runner, winget_path=lambda n: None))
assert c5.post("/api/tools/install", json={"tools": ["trivy"]}, headers=AUTH).status_code == 409

# upgrade: same fixed commands with the "upgrade" verb, refused during a scan, same checks on names
ran, scan = [], [False]
def runner_up(cmd):
    ran.append(cmd)
    return subprocess.CompletedProcess(cmd, 0, "Successfully installed\n", "")
c6 = client(Installer(runner=runner_up, winget_path=lambda n: "winget", busy=lambda: scan[0]))
up = lambda body: c6.post("/api/tools/upgrade", json=body, headers=AUTH)
assert c6.post("/api/tools/upgrade", json={"tools": ["trivy"]}).status_code == 401
assert up({"tools": []}).status_code == 422 and up({"tools": ["trivy"], "id": "Evil.Pkg"}).status_code == 422
assert up({"tools": ["semgrep"]}).status_code == 404 and ran == []
scan[0] = True
r = up({"tools": ["trivy"]})
assert r.status_code == 409 and "scan is running" in r.json()["detail"] and ran == []
scan[0] = False
assert up({"tools": ["trivy", "java"]}).status_code == 202
for _ in range(100):
    if c6.get("/api/tools/install", headers=AUTH).json()["state"] != "running":
        break
    time.sleep(0.05)
assert [x[:2] + x[2:4] for x in ran] == [["winget", "upgrade", "--id", targets()["trivy"]], ["winget", "upgrade", "--id", JAVA_WINGET]], ran
assert ran[0][4:] == ["--exact", "--accept-package-agreements", "--accept-source-agreements", "--silent", "--disable-interactivity"]
scan[0] = True                                                                      # a scan does not block a first install
assert c6.post("/api/tools/install", json={"tools": ["nmap"]}, headers=AUTH).status_code == 202

# every package id is a plain winget id (no spaces or shell characters) and every winget tool is installable
ids = targets()
assert all(v.replace(".", "").replace("-", "").isalnum() for v in ids.values()), ids
assert {t.name for t in TOOLS if t.winget} | {"java"} == set(ids)

# plan 10.3: the app records a tool in installed-tools.txt only when it was absent and its install worked
man = tmp / "installed-tools.txt"
had, rc_install, seen = set(), [0], []
def fake(cmd):
    seen.append(cmd[1])
    if cmd[1] == "list":
        return subprocess.CompletedProcess(cmd, 0 if cmd[3] in had else 1, "", "")
    return subprocess.CompletedProcess(cmd, rc_install[0], "", "")
m = Installer(runner=fake, winget_path=lambda n: "winget", manifest=man)
inst_cmd = lambda name, verb="install": ["winget", verb, "--id", ids[name], "--exact"]
step = lambda cmd, rec: {"cmds": [cmd], "venv": "", "record": rec}
m._install(step(inst_cmd("trivy"), "trivy"))
assert man.read_bytes() == f"winget|{ids['trivy']}|Trivy\r\n".encode(), man.read_bytes()
m._install(step(inst_cmd("trivy"), "trivy"))                                              # twice: still one line
m._install(step(inst_cmd("java"), "java"))
assert man.read_text().splitlines() == [f"winget|{ids['trivy']}|Trivy", f"winget|{JAVA_WINGET}|Java 21"], man.read_text()
had.add(ids["nmap"])
m._install(step(inst_cmd("nmap"), "nmap"))                                                # the user already had it
m._install(step(inst_cmd("grype", "upgrade"), None))                                      # an upgrade never records
rc_install[0] = 1
m._install(step(inst_cmd("syft"), "syft"))                                                # a failed install never records
assert len(man.read_text().splitlines()) == 2, man.read_text()
seen.clear()
Installer(runner=fake, winget_path=lambda n: "winget", manifest=None)._install(step(inst_cmd("syft"), "syft"))
assert seen == ["install"], "no manifest (a dev run): no extra winget list either"
def list_crash(cmd):
    if cmd[1] == "list":
        raise OSError("gone")
    return subprocess.CompletedProcess(cmd, 0, "", "")
Installer(runner=list_crash, winget_path=lambda n: "winget", manifest=man)._install(step(inst_cmd("ffuf"), "ffuf"))
assert "ffuf" not in man.read_text().lower(), "unsure whether it was there: not recorded"

# plan 10.7: a pip tool in the app's own venv is updated with that venv's pip, and only updated, never installed here
from tools import binpath
app = Path(tempfile.mkdtemp())
vpy = app / "pytools" / "bandit" / "Scripts" / "python.exe"
vpy.parent.mkdir(parents=True)
vpy.write_bytes(b"")
(app / "pytools" / "bandit" / "pyvenv.cfg").write_text(f"home = {sys.base_prefix}{os.linesep}")
binpath.APP_DIR = str(app)
try:
    ran.clear()
    pv = Installer(runner=runner_up, winget_path=lambda n: None)        # no winget: not needed for a venv update
    pv.start_many(["bandit"], upgrade=True)
    for _ in range(100):
        if pv.status()["state"] != "running":
            break
        time.sleep(0.05)
    assert ran == [[str(vpy), "-m", "pip", "install", "--upgrade", "--disable-pip-version-check", "--no-cache-dir", "bandit"]], ran
    pv._python = lambda: None                                          # no Python 3.10 to 3.13: a pip install is refused
    for names, up_, code_ in ((["bandit"], False, 409), (["semgrep"], True, 409 if os.name == "nt" else 404), (["bandit", "trivy"], True, 409)):
        try:
            pv.start_many(names, upgrade=up_)
            raise AssertionError(names)
        except InstallError as e:
            assert e.status == code_, (names, e.status)
    if os.name == "nt":      # a pinned download is updatable: Update fetches the version this app ships
        assert "trufflehog" in pv._plan(["trufflehog"], True)
        # the user's own pip copy (no app venv yet): Update makes the app's venv and never runs the user's pip
        pv._python = lambda: r"C:\Py313\python.exe"
        venv = str(app / "pytools" / "sqlmap")
        assert pv._plan(["sqlmap"], True)["sqlmap"]["cmds"] == [
            [r"C:\Py313\python.exe", "-m", "venv", "--clear", venv],
            [os.path.join(venv, "Scripts", "python.exe"), "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", "sqlmap"]]
finally:
    binpath.APP_DIR = None
print("installer: ok")

# winget has no newer package yet (the release page is ahead): not a failure, with a plain note
r = subprocess.CompletedProcess([], -1978335189, "No available upgrade found.\n", "")
up = Installer(runner=lambda cmd: r, winget_path=lambda n: r"C:\winget\winget.exe")
end = up._run_install([r"C:\winget\winget.exe", "upgrade", "--id", "x"])
assert end["state"] == "done" and "no newer package yet" in end["output"], end
end = up._run_install([r"C:\winget\winget.exe", "install", "--id", "x"])             # only an upgrade gets the soft answer
assert end["state"] == "failed", end
# the same code arrives unsigned on Windows, and some winget builds use another code with the same words
for code in (2316632107, 1, -1978335216):
    r = subprocess.CompletedProcess([], code, "No available upgrade found.\nNo newer package versions are available from the configured sources.\n", "")
    end = up._run_install([r"C:\winget\winget.exe", "upgrade", "--id", "x"])
    assert end["state"] == "done" and end["note"], (code, end)
r = subprocess.CompletedProcess([], 1, "Some other failure\n", "")
end = up._run_install([r"C:\winget\winget.exe", "upgrade", "--id", "x"])
assert end["state"] == "failed", end                                                 # a real failure stays one
print("ok upgrade-not-applicable")

# plan 10.9: a pip tool is installed into its own venv with a Python the app finds itself (PEP 514, never PATH)
from backend.installer import find_python
regs = [((3, 9), r"C:\Py39\python.exe"), ((3, 14), r"C:\Py314\python.exe"),
        ((3, 11), r"C:\Py311\python.exe"), ((3, 13), r"C:\Py313\python.exe")]
assert find_python(read=lambda: regs, works=lambda exe: True) == r"C:\Py313\python.exe"
assert find_python(read=lambda: regs, works=lambda exe: "313" not in exe) == r"C:\Py311\python.exe"   # one that does not run is skipped
assert find_python(read=lambda: [((3, 9), "a"), ((3, 14), "b")], works=lambda exe: True) is None
app2 = Path(tempfile.mkdtemp())
binpath.APP_DIR = str(app2)
try:
    pip_ran, pip_rc = [], [0]
    def pip_runner(cmd):
        pip_ran.append(cmd)
        if cmd[1:3] == ["-m", "venv"]:
            Path(cmd[-1], "Scripts").mkdir(parents=True, exist_ok=True)
        return subprocess.CompletedProcess(cmd, pip_rc[0] if cmd[1:3] == ["-m", "pip"] else 0, "ok\n", "")
    pi = Installer(runner=pip_runner, winget_path=lambda n: None, python=lambda: r"C:\Py313\python.exe", manifest=man)
    if os.name == "nt":
        c7 = client(pi)
        assert c7.post("/api/tools/sqlmap/install", json={"cmd": "calc"}, headers=AUTH).status_code == 202   # no winget needed
        s = wait_for(c7, {"done", "failed"})
        venv = str(app2 / "pytools" / "sqlmap")
        assert s["state"] == "done" and pip_ran == [
            [r"C:\Py313\python.exe", "-m", "venv", "--clear", venv],
            [os.path.join(venv, "Scripts", "python.exe"), "-m", "pip", "install", "--disable-pip-version-check", "--no-cache-dir", "sqlmap"]], pip_ran
        assert "sqlmap" not in man.read_text().lower(), "a venv is not listed: the uninstaller deletes all of pytools"
        pip_rc[0] = 1                                                   # a failed pip leaves no half-made venv behind
        assert c7.post("/api/tools/sqlmap/install", headers=AUTH).status_code == 202
        assert wait_for(c7, {"failed"}) and not os.path.exists(venv)
        # no Python and no winget: pip install is refused with a clear message
        nop_nowinget = Installer(runner=pip_runner, winget_path=lambda n: None, python=lambda: None)
        c8 = client(nop_nowinget)
        assert c8.post("/api/tools/sqlmap/install", headers=AUTH).status_code == 409
        # no Python, winget available: Python 3.13 is auto-installed and recorded in installed-tools.txt for clean uninstall
        pip_ran.clear()
        py_state = [None]
        man_py = app2 / "installed-tools.txt"
        def auto_py_runner(cmd):
            pip_ran.append(cmd)
            if cmd[1] == "list":
                return subprocess.CompletedProcess(cmd, 1 if py_state[0] is None else 0, "", "")
            if cmd[0] == "winget" and cmd[1] == "install":
                py_state[0] = r"C:\Py313\python.exe"
                return subprocess.CompletedProcess(cmd, 0, "Successfully installed\n", "")
            if cmd[1:3] == ["-m", "venv"]:
                Path(cmd[-1], "Scripts").mkdir(parents=True, exist_ok=True)
            return subprocess.CompletedProcess(cmd, 0, "ok\n", "")
        autop = Installer(runner=auto_py_runner, winget_path=lambda n: "winget", python=lambda: py_state[0], manifest=man_py)
        c9 = client(autop)
        assert c9.post("/api/tools/sqlmap/install", headers=AUTH).status_code == 202
        s = wait_for(c9, {"done", "failed"})
        assert s["state"] == "done", s
        py_install = next((c for c in pip_ran if c[0] == "winget" and c[1] == "install" and c[3] == "Python.Python.3.13"), None)
        assert py_install is not None and "--scope" in py_install and "user" in py_install, pip_ran
        assert any("InstallAllUsers=0" in a and "Include_launcher=0" in a for a in py_install), py_install
        assert any(c[1:3] == ["-m", "pip"] and "sqlmap" in c for c in pip_ran), pip_ran
        assert "winget|Python.Python.3.13|Python" in man_py.read_text(), man_py.read_text()
        assert "winget|Python.Launcher|Python Launcher (came with Python)" in man_py.read_text(), man_py.read_text()
finally:
    binpath.APP_DIR = None
# an antivirus that removes the download mid-install is named, instead of a bare Errno 22; any other failure gets no such hint
av_err = "ERROR: Could not install packages due to an OSError: [Errno 22] Invalid argument: 'C:\\Temp\\pip-unpack-x\\A.zip'\n"
av = Installer(runner=lambda cmd: subprocess.CompletedProcess(cmd, 1, "", av_err), winget_path=lambda n: None)._run_install(["py", "-m", "pip", "install", "x"])
assert av["state"] == "failed" and "Windows Security probably removed the download" in av["output"], av
plain = Installer(runner=lambda cmd: subprocess.CompletedProcess(cmd, 1, "", "ERROR: No matching distribution found" + chr(10)), winget_path=lambda n: None)._run_install(["py", "-m", "pip", "install", "x"])
assert plain["state"] == "failed" and "Windows Security" not in plain["output"], plain
print("ok pip-install")
