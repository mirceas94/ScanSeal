"""Plan 10.10: nuclei, httpx, trufflehog and dalfox come from one pinned GitHub release file, checked by SHA-256 before the
archive is opened; only the tool's exe is saved, into {app}\\bin\\<tool>. Nothing here touches the network."""
import hashlib
import io
import os
import sys
import tarfile
import tempfile
import time
import urllib.error
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.installer import InstallError, Installer, _GitHubOnly, download_tool
from tools import binpath, registry
from tools.registry import DOWNLOADS, Download

URL = "https://github.com/o/r/releases/download/v1/fake_windows_amd64"


def _zip(files: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n, data in files.items():
            z.writestr(n, data)
    return buf.getvalue()


def _tgz(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for n, data in files.items():
            info = tarfile.TarInfo(n)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _run(blob: bytes, ext: str, root: str, sha: str = "", served: bytes = b""):
    """download_tool for a fake pinned entry "fake" whose server returns `served` (default: the pinned blob)."""
    DOWNLOADS["fake"] = Download(URL + ext, sha or hashlib.sha256(blob).hexdigest(), len(blob), "fake.exe")
    try:
        return download_tool("fake", root, get=lambda url: io.BytesIO(served or blob))
    finally:
        del DOWNLOADS["fake"]


def _leftovers(root: str) -> list:
    return [os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs]


def test_good_zip_saves_only_the_exe():
    root = tempfile.mkdtemp()
    blob = _zip({"fake-v1/fake.exe": b"MZ good", "README.md": b"x", "LICENSE": b"y"})
    r = _run(blob, ".zip", root)
    assert r["state"] == "done", r
    assert _leftovers(root) == [os.path.join(root, "fake", "fake.exe")]      # no .part, no README, no LICENSE
    assert open(os.path.join(root, "fake", "fake.exe"), "rb").read() == b"MZ good"


def test_tar_gz():
    root = tempfile.mkdtemp()
    r = _run(_tgz({"fake.exe": b"MZ tar", "LICENSE": b"y"}), ".tar.gz", root)
    assert r["state"] == "done", r
    assert open(os.path.join(root, "fake", "fake.exe"), "rb").read() == b"MZ tar"


def test_wrong_hash_leaves_nothing():
    root = tempfile.mkdtemp()
    blob = _zip({"fake.exe": b"MZ good"})
    evil = _zip({"fake.exe": b"MZ evl"}).ljust(len(blob), b"\0")[: len(blob)]   # same size, other bytes
    r = _run(blob, ".zip", root, served=evil)
    assert r["state"] == "failed" and "SHA-256" in r["output"], r
    assert _leftovers(root) == [] and not os.path.exists(os.path.join(root, "fake"))


def test_oversize_stops():
    root = tempfile.mkdtemp()
    blob = _zip({"fake.exe": b"MZ good"})
    r = _run(blob, ".zip", root, served=blob + b"more")
    assert r["state"] == "failed" and "larger" in r["output"], r
    assert _leftovers(root) == []


def test_archive_paths_are_never_used():
    parent = tempfile.mkdtemp()
    root = os.path.join(parent, "bin")
    blob = _zip({"../../evil.exe": b"MZ evil", "../fake.dll": b"x", "dir/fake.exe": b"MZ good"})
    r = _run(blob, ".zip", root)
    assert r["state"] == "done", r
    assert _leftovers(parent) == [os.path.join(root, "fake", "fake.exe")], _leftovers(parent)


def test_two_copies_of_the_exe_is_refused():
    root = tempfile.mkdtemp()
    r = _run(_zip({"a/fake.exe": b"1", "b/fake.exe": b"2"}), ".zip", root)
    assert r["state"] == "failed" and "found 2" in r["output"], r
    assert _leftovers(root) == []


def test_failed_download_keeps_a_working_copy():
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "fake"))
    with open(os.path.join(root, "fake", "fake.exe"), "wb") as f:
        f.write(b"MZ old")
    r = _run(_zip({"fake.exe": b"MZ new"}), ".zip", root, sha="0" * 64)
    assert r["state"] == "failed"
    assert open(os.path.join(root, "fake", "fake.exe"), "rb").read() == b"MZ old"


def test_bare_exe_release_is_saved_after_the_hash_check():
    root = tempfile.mkdtemp()
    r = _run(b"MZ bare", ".exe", root)
    assert r["state"] == "done" and open(os.path.join(root, "fake", "fake.exe"), "rb").read() == b"MZ bare", r
    bad = _run(b"MZ bare", ".exe", tempfile.mkdtemp(), served=b"MZ evil!")
    assert bad["state"] == "failed", bad


def test_redirects_only_to_github_over_https():
    h = _GitHubOnly()
    for bad in ("http://objects.githubusercontent.com/x", "https://evil.example/x", "https://github.com.evil.example/x"):
        try:
            h.redirect_request(None, None, 302, "", {}, bad)
            raise AssertionError(bad)
        except urllib.error.URLError:
            pass


def test_pins_are_github_release_files():
    for name, d in DOWNLOADS.items():
        assert d.url.startswith("https://github.com/") and "/releases/download/" in d.url, name
        assert len(d.sha256) == 64 and int(d.sha256, 16) >= 0 and d.member == name + ".exe", name
        assert name in registry.BY_NAME and not registry.BY_NAME[name].winget and not registry.BY_NAME[name].pip, name


def test_install_hint_and_lookup():
    old = binpath.APP_DIR
    app = tempfile.mkdtemp()
    try:
        binpath.APP_DIR = None
        assert registry.install_hint(registry.BY_NAME["nuclei"])["method"] == "manual"      # a dev run cannot download
        binpath.APP_DIR = app
        if os.name == "nt":
            h = registry.install_hint(registry.BY_NAME["nuclei"])
            assert h["method"] == "download" and h["target"] == "nuclei" and DOWNLOADS["nuclei"].sha256 in h["command"], h
        os.makedirs(os.path.join(app, "bin", "dalfox"))
        exe = os.path.join(app, "bin", "dalfox", "dalfox.exe")
        open(exe, "wb").close()
        assert binpath.candidates("dalfox")[0] == exe       # the app's own copy first
    finally:
        binpath.APP_DIR = old


def _refused(fn, status: int) -> None:
    try:
        fn()
    except InstallError as e:
        assert e.status == status, (e.status, str(e))
        return
    raise AssertionError("not refused")


def test_installer_runs_downloads_without_winget():
    if os.name != "nt":
        return
    old = binpath.APP_DIR
    binpath.APP_DIR = tempfile.mkdtemp()
    got = []
    try:
        i = Installer(runner=lambda c: (_ for _ in ()).throw(AssertionError(c)), winget_path=lambda n: None,
                      download=lambda name, root: got.append((name, root)) or {"state": "done", "returncode": 0, "output": "ok"})
        i.start_many(["httpx", "trufflehog"])
        for _ in range(100):
            if i.status()["state"] != "running":
                break
            time.sleep(0.02)
        assert i.status()["state"] == "done", i.status()
        root = os.path.join(binpath.APP_DIR, "bin")
        assert got == [("httpx", root), ("trufflehog", root)], got
        i.start_many(["httpx"], upgrade=True)       # pinned: "update" fetches the version this app ships again (PR 35)
        for _ in range(100):
            if i.status()["state"] != "running":
                break
            time.sleep(0.02)
        assert i.status()["state"] == "done" and got[-1] == ("httpx", root), (i.status(), got)
        _refused(lambda: i.start("not-a-tool"), 404)
        _refused(lambda: i.start_many(["httpx", "trivy"]), 409)         # trivy needs winget, which is missing
        binpath.APP_DIR = None
        _refused(lambda: i.start("nuclei"), 404)                         # a dev run has no app folder to download into
    finally:
        binpath.APP_DIR = old


if __name__ == "__main__":
    for k, v in list(globals().items()):
        if k.startswith("test_"):
            v()
    print("ok")
