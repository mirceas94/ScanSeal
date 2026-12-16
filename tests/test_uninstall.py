"""Plan 9.19 step 1: Remove a download tool or a pip tool the app installed. Only the app's own folders and the tool's own data
folders are deleted, nothing comes from the request body, scan history stays."""
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.installer import Installer
from backend.server import create_app
from backend.uninstall import RemoveError, Remover
from tools import binpath
from tools.registry import BY_NAME, check_tool

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ROOT = Path(tempfile.mkdtemp())
APP = ROOT / "Aplicație Ș test" / "app"          # spaces and non-ASCII, like a real install path
HOME, ROAMING, LOCAL, OUTSIDE = ROOT / "home", ROOT / "roaming", ROOT / "local", ROOT / "outside"


def touch(p, text="x", readonly=False):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    if readonly:
        os.chmod(p, stat.S_IREAD)
    return p


def build():
    for t in ("nuclei", "httpx", "dalfox"):
        touch(APP / "bin" / t / f"{t}.exe")
    touch(APP / "bin" / "nuclei" / "templates" / "ro.txt", readonly=True)   # a read-only file must not stop the delete
    for pkg in ("bandit", "semgrep"):
        (ROOT / "py-home").mkdir(exist_ok=True)
        touch(APP / "pytools" / pkg / "pyvenv.cfg", f"home = {ROOT / 'py-home'}\n")
        touch(APP / "pytools" / pkg / "Scripts" / f"{pkg}.exe")
    touch(APP / "scan-history.db", "history")                                    # scan history lives next to the tools: it stays
    for d in (ROAMING / "nuclei", ROAMING / "uncover", LOCAL / "nuclei", ROAMING / "httpx", HOME / "nuclei-templates", HOME / ".semgrep", ROAMING / "other-app",
              HOME / ".config" / "dalfox"):
        touch(d / "data.txt")
    touch(HOME / ".cache" / "semgrep_version")
    touch(OUTSIDE / "sentinel.txt")


build()
SAVED_ENV = os.environ.copy()
os.environ.update(APPDATA=str(ROAMING), LOCALAPPDATA=str(LOCAL), USERPROFILE=str(HOME), HOME=str(HOME))
binpath.APP_DIR = str(APP)
state = {"scan": False, "install": False}
rem = Remover(busy=lambda: state["scan"], installing=lambda: state["install"])
c = TestClient(create_app(TOKEN, history_db=ROOT / "h.db", installer=Installer(runner=lambda cmd: None), remover=rem), base_url="http://127.0.0.1")


def post(name, body=None):
    return c.post(f"/api/tools/{name}/remove", json=body if body is not None else {}, headers=AUTH)


try:
    assert c.post("/api/tools/nuclei/remove", json={}).status_code == 401 and c.get("/api/tools/nuclei/remove").status_code == 401

    # --- refused: unknown, winget, not installed by the app (a copy of the user's own is never ours), scan, install
    assert post("not-a-tool").status_code == 404
    r = post("trivy")
    assert r.status_code == 409 and "installed ScanSeal" in r.json()["detail"], r.text      # a dev run keeps no list of what it installed
    r = post("katana")                      # a download tool with no folder under {app}\bin: the user's own copy, or none
    assert r.status_code == 409 and "not installed by ScanSeal" in r.json()["detail"], r.text
    state["scan"] = True
    assert post("nuclei").status_code == 409 and (APP / "bin" / "nuclei" / "nuclei.exe").is_file(), "refused during a scan"
    state["scan"], state["install"] = False, True
    assert post("nuclei").status_code == 409 and (APP / "bin" / "nuclei" / "nuclei.exe").is_file(), "refused during an install"
    state["install"] = False

    # --- nothing from the request: a path or any other field is rejected, the body decides only yes/no for the data folders
    assert post("nuclei", {"path": str(OUTSIDE)}).status_code == 422 and (OUTSIDE / "sentinel.txt").is_file()
    assert post("nuclei", {"delete_data": "yes please"}).status_code == 422
    assert post("..\\..\\outside").status_code in (404, 405) and (OUTSIDE / "sentinel.txt").is_file()

    # --- the plan lists what would go and deletes nothing
    p = c.get("/api/tools/nuclei/remove", headers=AUTH).json()
    assert p["folder"] == str(APP / "bin" / "nuclei"), p
    assert sorted(p["data"]) == sorted(str(x) for x in (ROAMING / "nuclei", ROAMING / "uncover", LOCAL / "nuclei", HOME / "nuclei-templates")), p
    assert c.get("/api/tools/dalfox/remove", headers=AUTH).json()["data"] == [str(HOME / ".config" / "dalfox")], "VM run 4: dalfox settings stayed"
    assert (APP / "bin" / "nuclei").is_dir() and (ROAMING / "nuclei").is_dir()
    assert c.get("/api/tools/katana/remove", headers=AUTH).status_code == 409

    # --- the Remove button is offered only for the app's own copy
    spec = BY_NAME["nuclei"]
    with mock.patch("tools.registry._detect", return_value=(str(APP / "bin" / "nuclei" / "nuclei.exe"), "3.11.1")):
        assert check_tool(spec)["removable"] is True
    with mock.patch("tools.registry._detect", return_value=(r"C:\Tools\nuclei.exe", "3.11.1")):
        assert check_tool(spec)["removable"] is False, "the user's own copy: no Remove button"
    with mock.patch("tools.registry._detect", return_value=(str(APP / "pytools" / "bandit" / "Scripts" / "bandit.exe"), "1.8")), \
            mock.patch("tools.registry.pytools_exe", return_value=str(APP / "pytools" / "bandit" / "Scripts" / "bandit.exe")):
        assert check_tool(BY_NAME["bandit"])["removable"] is True
        assert check_tool(BY_NAME["bandit"])["own_copy"] is False
    with mock.patch("tools.registry._detect", return_value=(r"C:\Py\Scripts\bandit.exe", "1.8")):
        d = check_tool(BY_NAME["bandit"])
        assert d["own_copy"] is (os.name == "nt") and d["removable"] is False, "the user's own copy: Update adds the app's copy"

    # --- download tool, data kept: the folder (with a read-only file) and nothing else goes
    r = post("nuclei", {"delete_data": False})
    assert r.status_code == 200 and r.json() == {"state": "done", "tool": "nuclei", "removed": [str(APP / "bin" / "nuclei")], "data": []}, r.text
    assert not (APP / "bin" / "nuclei").exists()
    assert (APP / "bin" / "httpx" / "httpx.exe").is_file() and (APP / "bin" / "dalfox" / "dalfox.exe").is_file(), "other tools untouched"
    assert all((d / "data.txt").is_file() for d in (ROAMING / "nuclei", ROAMING / "uncover", HOME / "nuclei-templates")), "data kept by default"
    assert post("nuclei").status_code == 409, "gone: a second Remove has nothing to do"

    # --- download tool with its data folders: only httpx's own, not a neighbour's
    r = post("httpx", {"delete_data": True})
    assert r.status_code == 200 and r.json()["removed"] == [str(APP / "bin" / "httpx")] and r.json()["data"] == [str(ROAMING / "httpx")], r.text
    assert not (ROAMING / "httpx").exists() and (ROAMING / "other-app" / "data.txt").is_file() and (ROAMING / "nuclei" / "data.txt").is_file()

    # --- pip tool: its venv goes, another tool's venv stays; data folder and a data file for semgrep
    r = post("bandit")
    assert r.status_code == 200 and not (APP / "pytools" / "bandit").exists() and (APP / "pytools" / "semgrep" / "Scripts" / "semgrep.exe").is_file(), r.text
    r = post("semgrep", {"delete_data": True})
    assert r.status_code == 200 and not (APP / "pytools" / "semgrep").exists(), r.text
    assert not (HOME / ".semgrep").exists() and not (HOME / ".cache" / "semgrep_version").exists() and (HOME / ".cache").is_dir()

    # --- sqlmap keeps its history in Local\sqlmap: offered, and gone with delete_data; ZAP and Syft caches are listed too
    touch(APP / "pytools" / "sqlmap" / "Scripts" / "sqlmap.exe")
    touch(LOCAL / "sqlmap" / "history" / "sqlmap.hst")
    r = post("sqlmap", {"delete_data": True})
    assert r.status_code == 200 and not (APP / "pytools" / "sqlmap").exists() and not (LOCAL / "sqlmap").exists(), r.text
    from backend.uninstall import _data_paths
    for d in (LOCAL / "org.graalvm.polyglot", HOME / ".cache" / "selenium", HOME / ".scanseal" / "zap", LOCAL / "cache" / "syft"):
        touch(d / "data.txt")
    assert sorted(_data_paths("zap")) == sorted(str(x) for x in (LOCAL / "org.graalvm.polyglot", HOME / ".cache" / "selenium", HOME / ".scanseal" / "zap"))
    assert _data_paths("syft") == [str(LOCAL / "cache" / "syft")]

    # --- a link or junction in place of the tool folder is refused: deleting through it would reach a folder that is not ours
    (APP / "bin" / "dalfox").rename(APP / "bin" / "dalfox-real")
    made = subprocess.run(["cmd", "/c", "mklink", "/J", str(APP / "bin" / "dalfox"), str(OUTSIDE)], capture_output=True).returncode == 0 if os.name == "nt" else False
    assert made or os.name != "nt", "mklink /J failed: the junction case was not tested"
    if made:
        r = post("dalfox")
        assert r.status_code == 409 and (OUTSIDE / "sentinel.txt").is_file(), r.text
        os.rmdir(APP / "bin" / "dalfox")                         # removes the junction only
    (APP / "bin" / "dalfox-real").rename(APP / "bin" / "dalfox")
    # the same for a data folder: a junction is not followed, and the target stays
    (ROAMING / "uncover").rename(ROAMING / "uncover-real")
    if os.name == "nt" and subprocess.run(["cmd", "/c", "mklink", "/J", str(ROAMING / "uncover"), str(OUTSIDE)], capture_output=True).returncode == 0:
        touch(APP / "bin" / "nuclei" / "nuclei.exe")
        assert str(ROAMING / "uncover") not in rem.plan("nuclei")["data"]
        assert post("nuclei", {"delete_data": True}).status_code == 200 and (OUTSIDE / "sentinel.txt").is_file()
        os.rmdir(ROAMING / "uncover")

    # --- the app folder is unknown (not the installed build): nothing to remove
    binpath.APP_DIR = None
    assert post("dalfox").status_code == 409
    binpath.APP_DIR = str(APP)

    # --- at the end: scan history and everything outside the allowed folders is still there
    assert (APP / "scan-history.db").read_text() == "history" and (OUTSIDE / "sentinel.txt").is_file()
    assert (ROAMING / "other-app" / "data.txt").is_file() and (APP / "bin" / "dalfox" / "dalfox.exe").is_file()

    # the class itself, without HTTP
    try:
        rem.remove("trivy")
        raise AssertionError("winget tool must be refused")
    except RemoveError as e:
        assert e.status == 409

    # ===== step 2: winget tools. Fake elevated helper, fake winget, a real manifest file ================================
    import threading
    import time
    from backend import removal, uninstall
    from tools.registry import NPCAP, TEMURIN_WINGET

    TRIVY = BY_NAME["trivy"].winget
    MAN = ROOT / "installed-tools.txt"
    LINES = ["winget|Insecure.Nmap|Nmap", f"exe|{NPCAP}|Npcap", "winget|ZAP.ZAP|OWASP ZAP", f"winget|{TEMURIN_WINGET}|Java 17 (Temurin, came with ZAP)",
             f"winget|{TRIVY}|Trivy", "winget|Evil.Package|Evil"]       # the last one: a line the user wrote by hand
    elevated, plain, gate, codes = [], [], threading.Event(), {}
    gate.set()

    def fake_elevate(args):
        elevated.append(args)
        gate.wait(5)
        if codes.get("declined"):
            return 1223
        Path(args[1]).write_bytes("".join(f"{i}|{codes.get(i, 0)}\r\n" for i in args[2:]).encode("ascii"))
        return 0

    def fake_run(cmd):
        plain.append(cmd)
        return codes.get(cmd[3], 0)

    def reset():
        MAN.write_bytes(("\r\n".join(LINES) + "\r\n").encode("ascii"))     # as the installer writes it; write_text would double the CR
        elevated.clear(), plain.clear()
        return Remover(busy=lambda: state["scan"], installing=lambda: state["install"], manifest=MAN, elevate=fake_elevate, run=fake_run,
                       installed=lambda n: False)

    def done(r):
        for _ in range(100):
            s = r.status()
            if s["state"] != "running":
                return s
            time.sleep(0.05)
        raise AssertionError(s)

    def left(*titles):
        return [ln for ln in LINES if not any(ln.endswith("|" + t) for t in titles)]

    with mock.patch.object(removal, "which", lambda n: r"C:\winget\winget.exe"):
        r2 = reset()
        # plan: what goes, whether Windows asks for permission; a tool the manifest does not list is the user's own
        p = r2.plan("nmap")
        assert [x["id"] for x in p["packages"]] == ["Insecure.Nmap", NPCAP] and p["elevated"] is True and p["folder"] == "", p
        p = r2.plan("trivy")
        assert [x["id"] for x in p["packages"]] == [TRIVY] and p["elevated"] is False
        try:
            r2.plan("gitleaks")
            raise AssertionError("gitleaks is not in the list: the user had it before")
        except RemoveError as e:
            assert e.status == 409 and "did not install" in str(e), e
        assert r2.can_remove("nmap") and not r2.can_remove("gitleaks")
        assert Remover(manifest=None).can_remove("nmap") is False, "a dev run keeps no list: nothing is removed"

        # a per-user package: no permission prompt, its line leaves the list, the others stay, data only when asked
        touch(LOCAL / "trivy" / "db.bin")
        assert r2.remove("trivy", delete_data=True)["state"] == "running"
        s = done(r2)
        assert s["state"] == "done" and not elevated and s["removed"] == ["Trivy"] and s["data"] == [str(LOCAL / "trivy")], s
        assert plain == [[r"C:\winget\winget.exe", "uninstall", "--id", TRIVY, "--exact", "--silent", "--disable-interactivity", "--accept-source-agreements"]], plain
        assert not (LOCAL / "trivy").exists(), "data folder"
        assert MAN.read_text().splitlines() == left("Trivy"), MAN.read_text()

        # Nmap: one elevated helper run for it and the Npcap it brought; both leave the list; the hand-written line is not run
        r2 = reset()
        r2.remove("nmap")
        s = done(r2)
        assert s["state"] == "done" and s["removed"] == ["Nmap", "Npcap"] and not plain, s
        assert len(elevated) == 1 and elevated[0][0] == "--remove-packages" and elevated[0][2:] == ["Insecure.Nmap", NPCAP], elevated
        assert MAN.read_text().splitlines() == left("Nmap", "Npcap") and "Evil.Package" in MAN.read_text()

        # ZAP takes the Temurin Java that came with it
        r2 = reset()
        r2.remove("zap")
        assert done(r2)["state"] == "done" and elevated[0][2:] == ["ZAP.ZAP", TEMURIN_WINGET]
        assert MAN.read_text().splitlines() == left("OWASP ZAP", "Java 17 (Temurin, came with ZAP)")

        # permission prompt declined: nothing removed, the list is unchanged, and the message says why
        r2 = reset()
        codes["declined"] = True
        r2.remove("nmap")
        s = done(r2)
        assert s["state"] == "failed" and "declined" in s["output"] and MAN.read_text().splitlines() == LINES, s
        del codes["declined"]

        # the tool goes but its companion fails: done, with the companion named, and its line stays for the uninstaller
        r2 = reset()
        codes[NPCAP] = 5
        r2.remove("nmap")
        s = done(r2)
        assert s["state"] == "done" and s["removed"] == ["Nmap"] and "Npcap (5)" in s["output"], s
        assert MAN.read_text().splitlines() == left("Nmap")
        del codes[NPCAP]

        # shared prerequisite: refused while another installed tool needs it; a companion another tool needs stays
        r2 = reset()
        with mock.patch.object(uninstall, "DEPENDENTS", {"Insecure.Nmap": ("zap",), TEMURIN_WINGET: ("trivy",)}):
            r3 = Remover(manifest=MAN, elevate=fake_elevate, run=fake_run, installed=lambda n: n in ("zap", "trivy"))
            try:
                r3.remove("nmap")
                raise AssertionError("Nmap is needed by ZAP here")
            except RemoveError as e:
                assert e.status == 409 and "needed by OWASP ZAP" in str(e), e
            p = r3.plan("zap")
            assert [x["id"] for x in p["packages"]] == ["ZAP.ZAP"] and "stays" in p["notes"][0], p
        assert not elevated and MAN.read_text().splitlines() == LINES

        # refused during a scan and during an install; one removal at a time; an install is refused while one runs
        r2 = reset()
        for key in ("scan", "install"):
            state[key] = True
            try:
                r2.remove("trivy")
                raise AssertionError(f"refused during {key}")
            except RemoveError as e:
                assert e.status == 409, e
            state[key] = False
        gate.clear()
        r4 = reset()
        c4 = TestClient(create_app(TOKEN, history_db=ROOT / "h4.db", installer=Installer(runner=lambda cmd: None), remover=r4), base_url="http://127.0.0.1")
        assert c4.get("/api/tools/remove").status_code == 401
        r = c4.post("/api/tools/zap/remove", json={}, headers=AUTH)
        assert r.status_code == 200 and r.json()["state"] == "running", r.text
        assert c4.post("/api/tools/nmap/remove", json={}, headers=AUTH).status_code == 409
        assert c4.post("/api/tools/trivy/install", headers=AUTH).status_code == 409, "no install while a removal runs"
        assert c4.get("/api/tools/remove", headers=AUTH).json()["state"] == "running"
        gate.set()
        s = done(r4)
        assert s["state"] == "done" and c4.get("/api/tools/remove", headers=AUTH).json()["state"] == "done"
        assert "Evil.Package" not in " ".join(sum(elevated, [])), "nothing from the manifest is run"
finally:
    binpath.APP_DIR = None
    os.environ.clear()
    os.environ.update(SAVED_ENV)
print("ok")
