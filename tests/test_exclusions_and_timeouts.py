"""v0.5.0 §4.4: persistent settings store, effective timeout helper, exclusion engine and pre-scan wiring."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.settings_store import (
    DEFAULT_SETTINGS_PATH,
    MAX_TOOL_TIMEOUT,
    MIN_TOOL_TIMEOUT,
    SettingsError,
    SettingsStore,
    effective_timeout,
)
from scanners.exclude import (
    MAX_EXCLUDE_PATTERNS,
    is_excluded,
    merge_exclude_paths,
    semgrep_exclude_args,
    to_rel_posix,
    trivy_skip_args,
    validate_exclude_paths,
)
from scanners.sast_scanner import SASTScanner, secret_files
from tools.adapters.hadolint import HadolintAdapter
from tools.adapters.mcp_scanner import McpScannerAdapter
from tools.adapters.shellcheck import ShellCheckAdapter
from tools.adapters.skillspector import SkillSpectorAdapter
from tools.trivy_tool import TrivyScanner


def _raises(exc, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc:
        return
    raise AssertionError(f"expected {exc.__name__} from {fn.__name__}")


def test_settings_store_defaults_and_roundtrip():
    assert DEFAULT_SETTINGS_PATH == Path.home() / ".scanseal" / "settings.json"
    assert (MIN_TOOL_TIMEOUT, MAX_TOOL_TIMEOUT) == (90, 7200)
    expected = {"timeout_multiplier": 1.0, "tool_timeouts": {}, "exclude_paths": []}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "nested" / "settings.json"
        store = SettingsStore(p)
        assert store.load() == expected
        saved = store.save({
            "timeout_multiplier": 2.5,
            "tool_timeouts": {"semgrep": 1200, "sast": 300},
            "exclude_paths": ["./tests/fixtures/**", "vendor\\**"],
        })
        assert saved == {
            "timeout_multiplier": 2.5,
            "tool_timeouts": {"semgrep": 1200, "sast": 300},
            "exclude_paths": ["tests/fixtures/**", "vendor/**"],
        }
        assert p.exists()
        assert store.load() == saved
        assert [x.name for x in p.parent.iterdir()] == ["settings.json"], "atomic write must leave no temp files"
        reset = store.reset()
        assert reset == expected and store.load() == expected
        # Boundary values are valid on save.
        boundary = store.save({
            "timeout_multiplier": 4.0,
            "tool_timeouts": {"semgrep": 90, "trivy": 7200, "dast": 300},
            "exclude_paths": ["tests/**"],
        })
        assert boundary["timeout_multiplier"] == 4.0
        assert boundary["tool_timeouts"] == {"semgrep": 90, "trivy": 7200, "dast": 300}
        assert store.save({"timeout_multiplier": 0.5})["exclude_paths"] == []


def test_settings_store_atomic_save_failure_keeps_old_file():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "settings.json"
        store = SettingsStore(p)
        store.save({"timeout_multiplier": 1.5})
        with mock.patch("backend.settings_store.os.replace", side_effect=OSError("disk full")):
            _raises(OSError, store.save, {"timeout_multiplier": 3.0})
        assert store.load()["timeout_multiplier"] == 1.5
        assert sorted(x.name for x in Path(d).iterdir()) == ["settings.json"]


def test_settings_store_load_fallbacks_and_sanitizing():
    defaults = {"timeout_multiplier": 1.0, "tool_timeouts": {}, "exclude_paths": []}
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "settings.json"
        p.write_text("{not json", encoding="utf-8")
        assert SettingsStore(p).load() == defaults
        p.write_text("[]", encoding="utf-8")
        assert SettingsStore(p).load() == defaults
        p.write_text(json.dumps({
            "timeout_multiplier": 99,
            "tool_timeouts": {"semgrep": 1, "trivy": 99999, "madeup": 300, "npm": "slow"},
            "exclude_paths": ["ok/**", "-bad", 5, "../escape", "/abs/**", "C:/drive/**", "a\x00b"],
            "unknown_setting": True,
        }), encoding="utf-8")
        loaded = SettingsStore(p).load()
        assert loaded["timeout_multiplier"] == 4.0
        assert loaded["tool_timeouts"] == {"semgrep": 90, "trivy": 7200}
        assert loaded["exclude_paths"] == ["ok/**"]
        p.write_text(json.dumps({
            "timeout_multiplier": 0.1,
            "tool_timeouts": "bad",
            "exclude_paths": "bad",
        }), encoding="utf-8")
        loaded = SettingsStore(p).load()
        assert loaded["timeout_multiplier"] == 0.5
        assert loaded["tool_timeouts"] == {} and loaded["exclude_paths"] == []
        # A directory at the settings path is unreadable as a file: fall back safely.
        assert SettingsStore(Path(d)).load() == defaults


def test_settings_store_save_validation_errors():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "settings.json"
        store = SettingsStore(p)
        bad_cases = [
            "not-a-dict",
            {"unknown_key": 1},
            {"timeout_multiplier": 0.4},
            {"timeout_multiplier": 4.1},
            {"timeout_multiplier": "fast"},
            {"timeout_multiplier": True},
            {"tool_timeouts": []},
            {"tool_timeouts": {"madeup": 300}},
            {"tool_timeouts": {"semgrep": 89}},
            {"tool_timeouts": {"semgrep": 7201}},
            {"tool_timeouts": {"semgrep": "300"}},
            {"tool_timeouts": {"semgrep": True}},
            {"exclude_paths": "tests/**"},
            {"exclude_paths": [""]},
            {"exclude_paths": ["--flag"]},
            {"exclude_paths": ["bad\x00"]},
            {"exclude_paths": ["bad\n"]},
            {"exclude_paths": ["/etc/**"]},
            {"exclude_paths": ["C:/Windows/**"]},
            {"exclude_paths": ["../secrets/**"]},
            {"exclude_paths": ["a/../b"]},
            {"exclude_paths": ["x"] * (MAX_EXCLUDE_PATTERNS + 1)},
            {"tool_timeouts": {"semgrep": 300}, "extra": 1},
        ]
        for case in bad_cases:
            try:
                store.save(case)
                raise AssertionError(f"accepted invalid settings: {case!r}")
            except SettingsError as exc:
                assert isinstance(exc, ValueError)
        assert not p.exists(), "failed saves must not create the settings file"


def test_effective_timeout_precedence_and_clamps():
    cfg = SimpleNamespace(tool_timeouts={"semgrep": 1500}, timeout_multiplier=2.0)
    settings = {"tool_timeouts": {"semgrep": 300}, "timeout_multiplier": 0.5}
    assert effective_timeout(cfg, "semgrep", 600, settings) == 1500
    cfg_other = SimpleNamespace(tool_timeouts={"trivy": 1000}, timeout_multiplier=2.0)
    assert effective_timeout(cfg_other, "semgrep", 600, settings) == 300
    assert effective_timeout(SimpleNamespace(timeout_multiplier=2.0), "semgrep", 600) == 1200
    assert effective_timeout(None, "semgrep", 600, {"timeout_multiplier": 1.5}) == 900
    assert effective_timeout(SimpleNamespace(timeout_multiplier=2.0), "semgrep", 100,
                             {"timeout_multiplier": 1.5}) == 200
    assert effective_timeout(None, "semgrep", 600) == 600
    assert effective_timeout({"timeout_multiplier": 2.0}, "semgrep", 600) == 1200
    # 90 s floor (keeps derived internal flags like max(30, timeout - 60) >= 30)
    assert effective_timeout(None, "semgrep", 100, {"timeout_multiplier": 0.5}) == 90
    assert effective_timeout(SimpleNamespace(timeout_multiplier=0.5), "semgrep", 100) == 90
    assert effective_timeout(SimpleNamespace(tool_timeouts={"semgrep": 5}), "semgrep", 600) == 90
    assert max(30, effective_timeout(None, "semgrep", 100, {"timeout_multiplier": 0.5}) - 60) == 30
    # 7200 s cap
    assert effective_timeout(None, "semgrep", 4000, {"timeout_multiplier": 4.0}) == 7200
    assert effective_timeout(SimpleNamespace(tool_timeouts={"semgrep": 99999}), "semgrep", 600) == 7200
    # Never reads ~/.scanseal/settings.json implicitly.
    with mock.patch.object(SettingsStore, "load", side_effect=AssertionError("must not load")):
        assert effective_timeout(None, "semgrep", 600) == 600
        assert effective_timeout(SimpleNamespace(tool_timeouts={}), "semgrep", 600) == 600


def test_validate_and_merge_exclude_paths():
    assert validate_exclude_paths(["./vendor\\**", "  tests/fixtures/**  "]) == ["vendor/**", "tests/fixtures/**"]
    assert validate_exclude_paths(None) == [] and validate_exclude_paths([]) == []
    assert len(validate_exclude_paths([f"d{i}/**" for i in range(MAX_EXCLUDE_PATTERNS)])) == MAX_EXCLUDE_PATTERNS
    for bad in (5, "-x", "", "   ", "a\x00b", "a\nb", "/etc/**", "C:/Windows/**", "..", "../x", "a/../b"):
        _raises(ValueError, validate_exclude_paths, [bad])
    _raises(ValueError, validate_exclude_paths, "tests/**")
    _raises(ValueError, validate_exclude_paths, [123])
    _raises(ValueError, validate_exclude_paths, [f"d{i}/**" for i in range(MAX_EXCLUDE_PATTERNS + 1)])

    assert merge_exclude_paths(["a/**"], ["b/**", "a/**"], ["./c/"]) == ["a/**", "b/**", "c/"]
    merged = merge_exclude_paths([f"a{i}/**" for i in range(60)], [f"b{i}/**" for i in range(60)])
    assert len(merged) == MAX_EXCLUDE_PATTERNS and merged[0] == "a0/**" and merged[-1] == "b39/**"


def test_to_rel_posix():
    assert to_rel_posix(r"C:\repo\tests\fixtures\fake.env", r"C:\repo") == "tests/fixtures/fake.env"
    assert to_rel_posix("/home/u/repo/vendor/a.go", "/home/u/repo/") == "vendor/a.go"
    assert to_rel_posix("./src//a.py") == "src/a.py"
    assert to_rel_posix("src\\a.py") == "src/a.py"
    assert to_rel_posix(r"C:\repo\a.py", r"C:\REPO") == "a.py"
    assert to_rel_posix("/repo/a.py") == "repo/a.py"
    assert to_rel_posix("") == ""


def test_is_excluded_globs():
    assert is_excluded("tests/fixtures/fake.env", ["tests/fixtures/**"])
    assert is_excluded("tests/fixtures/sub/a.py", ["tests/fixtures/**"])
    assert not is_excluded("src/tests/fixtures/a.py", ["tests/fixtures/**"])
    assert not is_excluded("tests/fixtures2/a.py", ["tests/fixtures/**"])

    assert is_excluded("vendor/pkg/a.go", ["vendor/**"])
    assert is_excluded("vendor/pkg/a.go", ["vendor/"])
    assert not is_excluded("src/vendor/pkg/a.go", ["vendor/**"])
    assert not is_excluded("src/vendor/pkg/a.go", ["vendor/"])

    assert is_excluded("generated/a.py", ["**/generated/**"])
    assert is_excluded("src/generated/b.py", ["**/generated/**"])
    assert is_excluded("src/x/generated/deep/c.py", ["**/generated/**"])
    assert not is_excluded("src/generated2/b.py", ["**/generated/**"])
    assert not is_excluded("mygenerated/a.py", ["**/generated/**"])

    assert is_excluded("dist/app.min.js", ["*.min.js"])
    assert is_excluded("app.min.js", ["*.min.js"])
    assert not is_excluded("dist/app.js", ["*.min.js"])
    assert not is_excluded("dist/app.min.js.map", ["*.min.js"])

    assert is_excluded("docs/foo.md", ["docs/*.md"])
    assert not is_excluded("docs/sub/foo.md", ["docs/*.md"])
    assert not is_excluded("docs/foo.txt", ["docs/*.md"])

    assert is_excluded(r"C:\repo\tests\fixtures\fake.env", ["tests/fixtures/**"], r"C:\repo")
    assert is_excluded(r"C:\repo\vendor\pkg\a.go", ["vendor\\**"], r"C:\repo")
    assert is_excluded("/repo/vendor/pkg/a.go", ["vendor/**"], "/repo")
    assert is_excluded("ANY/DIR/APP.MIN.JS", ["*.min.js"], case_sensitive=False)
    assert not is_excluded("ANY/DIR/APP.MIN.JS", ["*.min.js"], case_sensitive=True)
    assert is_excluded("a.py", ["**/*.py"]) and is_excluded("x/y/a.py", ["**/*.py"])
    assert is_excluded("src/a.py", ["src/*.py"]) and not is_excluded("src/sub/a.py", ["src/*.py"])
    assert not is_excluded("src/a.py", [])
    assert not is_excluded("src/a.py", ["../bad/**"])


def test_tool_exclude_args():
    assert semgrep_exclude_args([]) == []
    assert semgrep_exclude_args(["tests/fixtures/**", "vendor/"]) == [
        "--exclude", "tests/fixtures/**", "--exclude", "vendor/"]
    _raises(ValueError, semgrep_exclude_args, ["--flag"])

    assert trivy_skip_args([]) == []
    assert trivy_skip_args(["vendor/**", "tests/fixtures/", "*.min.js", "docs/*.md"]) == [
        "--skip-dirs", "vendor", "--skip-dirs", "tests/fixtures",
        "--skip-files", "*.min.js", "--skip-files", "docs/*.md"]
    assert trivy_skip_args(["**/generated/**"]) == ["--skip-dirs", "**/generated"]
    _raises(ValueError, trivy_skip_args, ["-bad"])


def test_sast_scanner_exclusions():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel, text in {
            "tests/fixtures/fake.env": "PASSWORD=hunter2hunter2\n",
            "src/app.py": 'password = "hunter2hunter2"\n',
        }.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        patterns = ["tests/fixtures/**"]
        found = [os.path.relpath(p, root).replace("\\", "/") for p in secret_files(str(root), patterns)]
        assert found == ["src/app.py"], found

        scanner = SASTScanner()
        scanner.exclude_paths = patterns
        with mock.patch("scanners.sast_scanner.which", return_value=None):
            results = asyncio.run(scanner.analyze_code(str(root)))
        locs = [r.location.replace("\\", "/") for r in results]
        assert len(locs) == 1 and locs[0].endswith("src/app.py:1"), locs
        assert not any("tests/fixtures" in loc for loc in locs)


def test_sast_scanner_semgrep_exclude_args():
    captured = []

    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        captured.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"results": []}), "")

    with tempfile.TemporaryDirectory() as d:
        scanner = SASTScanner()
        scanner.exclude_paths = ["tests/fixtures/**", "vendor/"]
        with mock.patch("scanners.sast_scanner.which", return_value="semgrep"), \
             mock.patch("scanners.sast_scanner.arun_cmd", fake_run):
            asyncio.run(scanner._scan_directory(d))
        assert len(captured) == 1
        cmd = captured[0]
        assert cmd.count("--exclude") == 2
        idx = cmd.index("--exclude")
        assert cmd[idx + 1] == "tests/fixtures/**"
        assert cmd[-1] == d


def test_trivy_scanner_exclude_args():
    captured = []

    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        captured.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, json.dumps({"Results": []}), "")

    with tempfile.TemporaryDirectory() as d:
        with mock.patch("tools.trivy_tool.which", return_value="trivy.exe"), \
             mock.patch("tools.trivy_tool.arun_cmd", fake_run):
            trivy = TrivyScanner(d, exclude_paths=["vendor/**", "*.min.js"])
            assert asyncio.run(trivy.scan_all()) == []
            assert asyncio.run(trivy.scan_licenses()) == []
        assert len(captured) == 2
        for cmd in captured:
            assert "--skip-dirs" in cmd and cmd[cmd.index("--skip-dirs") + 1] == "vendor"
            assert "--skip-files" in cmd and cmd[cmd.index("--skip-files") + 1] == "*.min.js"
            assert cmd[-1] == d
        assert captured[0][:2] == ["trivy.exe", "fs"]


def test_dependency_scanner_passes_exclude_paths():
    from scanners import dependency_scanner as dep_mod

    created = []

    class FakeTrivy:
        def __init__(self, target_path=".", ctx=None, exclude_paths=()):
            created.append({"target": target_path, "ctx": ctx, "exclude_paths": list(exclude_paths)})
            self.error = ""

        def is_installed(self):
            return True

        async def scan_all(self):
            return []

    with tempfile.TemporaryDirectory() as d:
        scanner = dep_mod.DependencyScanner(exclude_paths=["vendor/**", "*.min.js"])
        scanner.root = os.path.abspath(d)
        with mock.patch.object(dep_mod, "TrivyScanner", FakeTrivy), \
             mock.patch.object(dep_mod, "TRIVY_TOOL_AVAILABLE", True):
            assert asyncio.run(scanner.scan_all_dependencies()) == []
        assert len(created) == 1
        assert created[0]["target"] == os.path.abspath(d)
        assert created[0]["exclude_paths"] == ["vendor/**", "*.min.js"]


def test_hadolint_adapter_exclusions():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / "Dockerfile").write_text("FROM x\n", encoding="utf-8")
        (root / "excluded").mkdir()
        (root / "excluded" / "Dockerfile").write_text("FROM x\n", encoding="utf-8")

        a = HadolintAdapter(SimpleNamespace(exclude_paths=["excluded/**"]))
        assert a.applies(d)
        rels = [os.path.relpath(f, d).replace("\\", "/") for f in a._files]
        assert rels == ["Dockerfile"], rels
        assert a.build_cmd("hadolint", d, ".") == ["hadolint", "-f", "json", "--no-color", a._files[0]]

        b = HadolintAdapter(SimpleNamespace(exclude_paths=["**"]))
        assert not b.applies(d)
        assert b.build_cmd("hadolint", d, ".") == ["hadolint", "-f", "json", "--no-color"]
        assert asyncio.run(b.run(d)) == [] and b.status["status"] == "skipped"


def test_shellcheck_adapter_exclusions():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel in ("scripts/ok.sh", "vendor/bad.sh"):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("#!/bin/sh\n", encoding="utf-8")

        a = ShellCheckAdapter(SimpleNamespace(exclude_paths=["vendor/**"]))
        assert a.applies(d)
        rels = [os.path.relpath(f, d).replace("\\", "/") for f in a._files]
        assert rels == ["scripts/ok.sh"], rels
        assert a.build_cmd("shellcheck.exe", d, ".") == [
            "shellcheck.exe", "-f", "json1", "-S", "info", a._files[0]]

        b = ShellCheckAdapter(SimpleNamespace(exclude_paths=["*.sh"]))
        assert not b.applies(d)
        assert b.build_cmd("shellcheck.exe", d, ".") == ["shellcheck.exe", "-f", "json1", "-S", "info"]
        assert asyncio.run(b.run(d)) == [] and b.status["status"] == "skipped"


def test_skillspector_adapter_exclusions():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        for rel in ("SKILL.md", "excluded/SKILL.md", "docs/readme.md"):
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("x", encoding="utf-8")

        a = SkillSpectorAdapter(SimpleNamespace(exclude_paths=["excluded/**"]))
        rels = [os.path.relpath(j, d).replace("\\", "/") for j in a.jobs(d)]
        assert rels == ["."], rels

        b = SkillSpectorAdapter(SimpleNamespace(exclude_paths=["SKILL.md"]))
        assert b.jobs(d) == []
        assert asyncio.run(b.run(d)) == [] and b.status["status"] == "skipped"


def test_mcp_scanner_adapter_exclusions():
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        (root / ".mcp.json").write_text(json.dumps({"mcpServers": {"x": {"command": "node"}}}), encoding="utf-8")
        (root / "excluded").mkdir()
        (root / "excluded" / "tools.json").write_text(
            json.dumps({"tools": [{"name": "t", "description": "d"}]}), encoding="utf-8")

        a = McpScannerAdapter(SimpleNamespace(exclude_paths=["excluded/**"]))
        rels = [(kind, os.path.relpath(p, d).replace("\\", "/")) for kind, p in a.jobs(d)]
        assert rels == [("config", ".mcp.json")], rels

        b = McpScannerAdapter(SimpleNamespace(exclude_paths=["**"]))
        assert b.jobs(d) == []
        assert asyncio.run(b.run(d)) == [] and b.status["status"] == "skipped"


if __name__ == "__main__":
    test_settings_store_defaults_and_roundtrip()
    test_settings_store_atomic_save_failure_keeps_old_file()
    test_settings_store_load_fallbacks_and_sanitizing()
    test_settings_store_save_validation_errors()
    test_effective_timeout_precedence_and_clamps()
    test_validate_and_merge_exclude_paths()
    test_to_rel_posix()
    test_is_excluded_globs()
    test_tool_exclude_args()
    test_sast_scanner_exclusions()
    test_sast_scanner_semgrep_exclude_args()
    test_trivy_scanner_exclude_args()
    test_dependency_scanner_passes_exclude_paths()
    test_hadolint_adapter_exclusions()
    test_shellcheck_adapter_exclusions()
    test_skillspector_adapter_exclusions()
    test_mcp_scanner_adapter_exclusions()
    print("exclusions and timeouts: ok")
