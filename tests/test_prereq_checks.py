"""Installer prerequisites: the PATH refresh that lets a just-installed tool (git for Gitleaks, Node, Java) be found without
restarting the app, and the --check-webview2 flag the installer calls."""
import os
import sys
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import backend.desktop as desktop
import tools.binpath as binpath
import tools.registry as reg


def test_refresh_path():
    sep = os.pathsep
    with mock.patch.dict(os.environ, {"PATH": sep.join([r"C:\keep\one", r"C:\keep\two"])}):
        binpath.refresh_path(lambda: [r"C:\NEW\bin", r"c:\keep\ONE", r"C:\keep\two" + "\\", r"C:\new\bin", r"C:\other"])
        # new entries appended once, duplicates skipped (case and trailing slash ignored), existing order kept
        assert os.environ["PATH"].split(sep) == [r"C:\keep\one", r"C:\keep\two", r"C:\NEW\bin", r"C:\other"]
        binpath.refresh_path(lambda: [r"C:\NEW\bin"])
        assert os.environ["PATH"].split(sep).count(r"C:\NEW\bin") == 1
    with mock.patch.dict(os.environ, {"PATH": ""}):
        binpath.refresh_path(lambda: [r"C:\only"])
        assert os.environ["PATH"] == r"C:\only"


def test_registry_paths_real():
    if os.name != "nt":
        assert binpath._registry_paths() == []
        return
    paths = binpath._registry_paths()
    assert paths and all("%" not in p for p in paths), paths    # variables are expanded
    assert any(p.lower().endswith("system32") for p in paths)


def test_clear_cache_refreshes_path():
    with mock.patch.object(reg, "refresh_path") as r:
        reg.clear_cache()
    r.assert_called_once()


def test_extra_folders():
    assert binpath._EXTRA["git"] and binpath._EXTRA["npm"]
    assert reg.GIT_WINGET == "Git.Git" and reg.WEBVIEW2_WINGET == "Microsoft.EdgeWebView2Runtime"


def test_check_webview2_flag():
    for present in (True, False):
        with mock.patch.object(desktop, "webview2_present", return_value=present):
            assert desktop.main(["--check-webview2"]) == (0 if present else 1)


def test_check_tool_flag():
    """The installer asks the app whether a pip tool is present (plan 10.7): only registry names, the app's own lookup."""
    from tools import registry
    with mock.patch.object(registry, "resolve", side_effect=lambda spec: "/x/bandit" if spec.name == "bandit" else None):
        assert desktop.main(["--check-tool", "bandit"]) == 0
        assert desktop.main(["--check-tool", "semgrep"]) == 1
        assert desktop.main(["--check-tool", "calc"]) == 1, "not a registry name"


if __name__ == "__main__":
    test_refresh_path()
    test_registry_paths_real()
    test_clear_cache_refreshes_path()
    test_extra_folders()
    test_check_webview2_flag()
    test_check_tool_flag()
    print("prereq checks: ok")
