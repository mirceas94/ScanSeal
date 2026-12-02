"""Plan 10.11: the uninstaller's elevated helper removes only known packages, with fixed commands, and the app records the
packages an install brings along (Temurin with ZAP, Npcap with Nmap) only when they were not there before.
Nothing here runs winget or an uninstaller."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend import installer as inst_mod
from backend import removal
from backend.installer import Installer
from tools.registry import JAVA_WINGET, NPCAP, TEMURIN_WINGET

NO_SLEEP = lambda s: None   # noqa: E731
removal.which = lambda name: r"C:\winget\winget.exe"


def test_unknown_ids_are_never_run():
    calls = []
    out = removal.remove_packages(["calc.exe", "Evil.Package", "--force"], run=lambda c: calls.append(c) or 0, sleep=NO_SLEEP)
    assert calls == [] and [rc for _, rc in out] == [removal.SKIPPED] * 3, out


def test_winget_fixed_command_and_retry():
    calls, codes = [], iter([1618, 0])
    out = removal.remove_packages([JAVA_WINGET, JAVA_WINGET], run=lambda c: calls.append(c) or next(codes), sleep=NO_SLEEP)
    assert out == [(JAVA_WINGET, 0)], out                 # once, although named twice
    assert calls[0] == [r"C:\winget\winget.exe", "uninstall", "--id", JAVA_WINGET, "--exact", "--silent",
                        "--disable-interactivity", "--accept-source-agreements"] and len(calls) == 2, calls
    assert removal.remove_packages([TEMURIN_WINGET], run=lambda c: removal.WINGET_GONE, sleep=NO_SLEEP) == [(TEMURIN_WINGET, 0)]
    assert removal.remove_packages([TEMURIN_WINGET], run=lambda c: 1603, sleep=NO_SLEEP) == [(TEMURIN_WINGET, 1603)]


def _program_files() -> str:
    pf = tempfile.mkdtemp()
    os.environ["ProgramFiles"] = pf
    os.environ["ProgramFiles(x86)"] = os.path.join(pf, "x86")
    return pf


def test_direct_uninstaller_quiet_switch_and_empty_folders():
    pf = _program_files()
    zap = os.path.join(pf, "ZAP", "Zed Attack Proxy")
    os.makedirs(os.path.join(zap, "lib"))
    exe = os.path.join(zap, "uninstall.exe")
    Path(exe).write_bytes(b"MZ")
    calls = []

    def run(cmd):
        calls.append(cmd)
        os.remove(cmd[0])       # like a real uninstaller, it deletes itself
        return 0
    assert removal.remove_packages(["ZAP.ZAP"], run=run, sleep=NO_SLEEP) == [("ZAP.ZAP", 0)]
    assert calls == [[exe, "-q"]] and not os.path.exists(os.path.join(pf, "ZAP")), calls   # empty folders removed

    npcap = os.path.join(pf, "Npcap")
    os.makedirs(npcap)
    Path(npcap, "uninstall.exe").write_bytes(b"MZ")
    Path(npcap, "user-notes.txt").write_text("x")
    assert removal.remove_packages([NPCAP], run=run, sleep=NO_SLEEP) == [(NPCAP, 0)]
    assert calls[-1][1] == "/S" and os.path.isfile(os.path.join(npcap, "user-notes.txt"))   # a folder with files stays


def test_untracked_leftover_files_go_but_users_files_stay():
    pf = _program_files()
    zap = os.path.join(pf, "ZAP", "Zed Attack Proxy")
    npcap = os.path.join(pf, "Npcap")
    for d, names in ((zap, ("uninstall.exe", "ZAP.desktop")), (npcap, ("uninstall.exe", "install.log", "NPFInstall.log", "mine.txt"))):
        os.makedirs(d)
        for n in names:
            Path(d, n).write_bytes(b"MZ")
    run = lambda c: os.remove(c[0]) or 0     # noqa: E731
    assert removal.remove_packages(["ZAP.ZAP", NPCAP], run=run, sleep=NO_SLEEP) == [("ZAP.ZAP", 0), (NPCAP, 0)]
    assert not os.path.exists(os.path.join(pf, "ZAP"))                      # only ZAP.desktop was left: folder gone
    assert os.listdir(npcap) == ["mine.txt"]                                # logs deleted, the user's file kept


def test_git_runs_its_live_inno_uninstaller_very_silently():
    pf = _program_files()
    git = os.path.join(pf, "Git")
    os.makedirs(git)
    for n in ("unins000.exe", "unins001.exe", "unins001.dat"):     # unins000 is a stale one without its .dat
        Path(git, n).write_bytes(b"MZ")
    calls = []
    run = lambda c: calls.append(c) or os.remove(c[0]) or 0     # noqa: E731
    assert removal.remove_packages(["Git.Git"], run=run, sleep=NO_SLEEP) == [("Git.Git", 0)]
    assert calls == [[os.path.join(git, "unins001.exe"), "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"]], calls


def test_direct_uninstaller_that_does_not_finish_fails():
    pf = _program_files()
    os.makedirs(os.path.join(pf, "x86", "Nmap"))
    Path(pf, "x86", "Nmap", "uninstall.exe").write_bytes(b"MZ")
    out = removal.remove_packages(["Insecure.Nmap"], run=lambda c: 0, sleep=NO_SLEEP)
    assert out == [("Insecure.Nmap", 1)], out
    assert removal.remove_packages([NPCAP], run=lambda c: 0, sleep=NO_SLEEP) == [(NPCAP, 0)]    # not installed: done


def test_result_file():
    out = os.path.join(tempfile.mkdtemp(), "r.txt")
    assert removal.main(out, ["nope"]) == 1
    assert Path(out).read_bytes() == b"nope|-2\r\n"


def test_companions_recorded_only_when_new():
    manifest = Path(tempfile.mkdtemp()) / "installed-tools.txt"
    temurin = iter([1, 0])      # winget list: absent before the ZAP install, present after

    def runner(cmd):
        if cmd[1] == "list" and cmd[3] == TEMURIN_WINGET:
            return subprocess.CompletedProcess(cmd, next(temurin), "", "")
        if cmd[1] == "list":
            return subprocess.CompletedProcess(cmd, 1, "", "")         # ZAP itself was not there
        return subprocess.CompletedProcess(cmd, 0, "ok", "")
    i = Installer(runner=runner, winget_path=lambda n: r"C:\winget\winget.exe", manifest=manifest)
    assert i._install(i._steps("zap", False, r"C:\winget\winget.exe", None, True))["state"] == "done"
    lines = manifest.read_text().splitlines()
    assert lines == ["winget|ZAP.ZAP|OWASP ZAP", f"winget|{TEMURIN_WINGET}|Java 17 (Temurin, came with ZAP)"], lines

    manifest.unlink()
    inst_mod.NPCAP_UNINSTALL = os.path.join(tempfile.mkdtemp(), "uninstall.exe")
    Path(inst_mod.NPCAP_UNINSTALL).write_bytes(b"MZ")     # Npcap was already there: never recorded
    i = Installer(runner=lambda c: subprocess.CompletedProcess(c, 1 if c[1] == "list" else 0, "", ""),
                  winget_path=lambda n: r"C:\winget\winget.exe", manifest=manifest)
    i._install(i._steps("nmap", False, r"C:\winget\winget.exe", None, True))
    assert manifest.read_text().splitlines() == ["winget|Insecure.Nmap|Nmap"]


def test_winget_empty_portable_folder_cleanup():
    old = os.environ.get("LOCALAPPDATA")
    tmp = tempfile.mkdtemp()
    os.environ["LOCALAPPDATA"] = tmp
    try:
        pkgs = Path(tmp, "Microsoft", "WinGet", "Packages")
        empty_dir = pkgs / "koalaman.shellcheck_Microsoft.Winget.Source_8wekyb3d8bbwe" / "sub"
        empty_dir.mkdir(parents=True)
        non_empty = pkgs / "koalaman.shellcheck_other"
        non_empty.mkdir(parents=True)
        (non_empty / "keep.txt").write_text("user file", encoding="utf-8")
        assert removal.remove_winget("koalaman.shellcheck", run=lambda c: 0, sleep=NO_SLEEP) == 0
        assert not (pkgs / "koalaman.shellcheck_Microsoft.Winget.Source_8wekyb3d8bbwe").exists()
        assert (non_empty / "keep.txt").is_file(), "folders with remaining files must never be deleted"
    finally:
        if old is None:
            os.environ.pop("LOCALAPPDATA", None)
        else:
            os.environ["LOCALAPPDATA"] = old


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
    print("ok")
