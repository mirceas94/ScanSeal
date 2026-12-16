"""Tests for tools/registry.py (no tool needs to be installed)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from tools import registry as r


def test_specs_consistent():
    names = [t.name for t in r.TOOLS]
    assert len(names) == len(set(names))
    for t in r.TOOLS:
        assert t.phase in ("network", "sast", "dependency", "dast") and t.tier in ("core", "A", "B")
        assert t.winget or t.pip or t.url, f"{t.name} has no install route"
    # every Tier A and Tier B tool from the plan is registered
    for n in "nuclei bandit syft grype sslyze ffuf feroxbuster httpx checkov hadolint trufflehog dalfox sqlmap".split():
        assert n in r.BY_NAME, n


def test_hints():
    assert r.install_hint(r.BY_NAME["bandit"]) == {"method": "pip", "command": "python -m pip install bandit"}
    assert r.install_hint(r.BY_NAME["syft"])["command"].startswith("winget install --id Anchore.Syft --exact")
    assert r.install_hint(r.BY_NAME["dalfox"])["method"] == "manual"


def test_pip_hint_in_installed_app():
    """Plan 10.9: in the installed app a pip tool gets a target (an install button) and names its own venv."""
    if os.name != "nt":
        return
    r._binpath.APP_DIR = r"C:\App"
    try:
        h = r.install_hint(r.BY_NAME["sqlmap"])
        assert h["target"] == "sqlmap" and r"C:\App\pytools\sqlmap\Scripts\python.exe" in h["command"], h
        assert "--clear" in h["command"], "Repair deletes the old venv: the user sees it"
        # one key for the venv folder: install builds pytools\<pip>, detection and Repair look in pytools\<exe>, update in pytools\<name>
        assert all(t.name == t.exe == t.pip for t in r.TOOLS if t.pip)
    finally:
        r._binpath.APP_DIR = None


def test_health_check_shape():
    out = r.health_check()
    assert len(out) == len(r.TOOLS)
    for d in out:
        assert d["installed"] == bool(d["path"]) and (d["installed"] or d["hint"])
    assert all(d["tier"] == "A" for d in r.health_check("A"))


def test_same_name_other_program_rejected():
    spec = r.BY_NAME["httpx"]
    real_find, real_probe = r.find, r._probe
    try:
        r.find = lambda s: "C:/py/httpx.exe"
        r._probe = lambda p, s: "Usage: httpx [OPTIONS] URL"           # the Python package
        r.clear_cache()
        assert not r.check_tool(spec)["installed"] and r.resolve(spec) is None
        r._probe = lambda p, s: "[INF] Current Version: v1.6.0 projectdiscovery.io"
        r.clear_cache()
        d = r.check_tool(spec)
        assert d["installed"] and d["version"].startswith("1.6") and r.resolve(spec) == "C:/py/httpx.exe"
    finally:
        r.find, r._probe = real_find, real_probe
        r.clear_cache()


def test_check_started_before_clear_does_not_cache_stale_answer():
    """A tool check that began while a tool was still installing must not outlive the clear_cache() that follows the install."""
    spec = r.BY_NAME["bandit"]
    real_find = r.find
    try:
        def slow_find(s):
            r.clear_cache()         # the install finishes while this check is still running
            return None             # ...and this check saw the tool as missing
        r.find = slow_find
        r.clear_cache()
        r.resolve(spec)
        r.find = lambda s: "C:/py/bandit.exe"
        assert r.resolve(spec) == "C:/py/bandit.exe"
    finally:
        r.find = real_find
        r.clear_cache()


def test_broken_launcher_shim_rejected():
    """Broken pip/uv launchers (uv trampoline error, ModuleNotFoundError traceback) must not report as installed."""
    spec = r.BY_NAME["skillspector"]
    real_find, real_probe, real_cands = r.find, r._probe, r.candidates
    try:
        r.find = lambda s: "C:/bad/skillspector.exe"
        r.candidates = lambda exe: ["C:/bad/skillspector.exe"]
        r._probe = lambda p, s: "error: uv trampoline failed to canonicalize script path\n"
        r.clear_cache()
        assert not r.check_tool(spec)["installed"] and r.resolve(spec) is None

        # Falls through to a working second candidate when available
        r.candidates = lambda exe: ["C:/bad/skillspector.exe", "C:/good/skillspector.exe"]
        r._probe = lambda p, s: (
            "Traceback (most recent call last):\nModuleNotFoundError: No module named 'skillspector'\n"
            if "bad" in p else "skillspector 2.13.8\n"
        )
        r.clear_cache()
        d = r.check_tool(spec)
        assert d["installed"] and d["version"] == "2.13.8" and r.resolve(spec) == "C:/good/skillspector.exe"
    finally:
        r.find, r._probe, r.candidates = real_find, real_probe, real_cands
        r.clear_cache()


def test_launch_cmd_uses_parent_python_in_standard_install():
    """Python3xx\\Scripts\\checkov.cmd has python.exe in Python3xx\\ (parent of Scripts\\), not Scripts\\."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        scripts = os.path.join(d, "Scripts")
        os.makedirs(scripts)
        py = os.path.join(d, "python.exe")
        script = os.path.join(scripts, "checkov")
        cmd = script + ".cmd"
        for p in (py, script, cmd):
            open(p, "w").close()
        assert r.launch(cmd) == [py, script], r.launch(cmd)


def test_zap_jar_version_and_meta_probe():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        bat = os.path.join(d, "zap.bat")
        open(bat, "w").close()
        assert r._zap_jar_version(bat) == ""
        open(os.path.join(d, "zap-2.17.0.jar"), "w").close()
        assert r._zap_jar_version(bat) == "2.17.0"
        assert r._probe(bat, r.BY_NAME["zap"]) == "2.17.0"


def test_guarddog_version_never_runs_guarddog():
    """`guarddog --version` crashes on a Windows code page and goes online: a good install showed as Missing."""
    real_run, real_meta = r._run, r._pip_pkg_version
    try:
        r._run = lambda p, a: "Traceback (most recent call last):\nUnicodeDecodeError: 'charmap' codec can't decode byte 0x90\n"
        r._pip_pkg_version = lambda p, dist: "2.10.0" if dist == "guarddog" else ""
        assert r._probe("C:/x/guarddog.exe", r.BY_NAME["guarddog"]) == "2.10.0"
    finally:
        r._run, r._pip_pkg_version = real_run, real_meta


if __name__ == "__main__":
    for f in (test_specs_consistent, test_hints, test_pip_hint_in_installed_app, test_health_check_shape,
              test_same_name_other_program_rejected, test_check_started_before_clear_does_not_cache_stale_answer,
              test_broken_launcher_shim_rejected, test_launch_cmd_uses_parent_python_in_standard_install,
              test_zap_jar_version_and_meta_probe, test_guarddog_version_never_runs_guarddog):
        f()
    print("all ok")
