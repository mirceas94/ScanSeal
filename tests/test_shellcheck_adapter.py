"""Tests for the ShellCheck adapter (no binary required)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from tools import binpath
from tools.adapters import ADAPTERS
from tools.adapters.shellcheck import ShellCheckAdapter, find_shell_scripts
from tools.registry import BY_NAME


def _make_tree(files):
    root = tempfile.mkdtemp()
    for rel in files:
        p = Path(root, rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("#!/bin/sh\necho $1\n", encoding="utf-8")
    return root


def test_registration_and_discovery():
    spec = BY_NAME["shellcheck"]
    assert ADAPTERS["shellcheck"] is ShellCheckAdapter
    assert spec.phase == "sast" and not spec.active and spec.winget == "koalaman.shellcheck"
    assert binpath._EXTRA["shellcheck"]

    tree = _make_tree(["scripts/deploy.sh", "ci/run.bash", "node_modules/pkg/install.sh", ".git/hooks/pre-commit.sh", "README.md"])
    found = [os.path.relpath(p, tree).replace("\\", "/") for p in find_shell_scripts(tree)]
    assert found == ["ci/run.bash", "scripts/deploy.sh"], found
    assert find_shell_scripts(_make_tree(["app.py", "README.md"])) == []


def test_cmd_and_parse():
    tree = _make_tree(["deploy.sh"])
    a = ShellCheckAdapter()
    assert a.applies(tree)
    cmd = a.build_cmd("shellcheck.exe", tree, "")
    assert cmd[:5] == ["shellcheck.exe", "-f", "json1", "-S", "info"]
    assert cmd[5].endswith("deploy.sh")

    sample = {
        "comments": [
            {"file": os.path.join(tree, "deploy.sh"), "line": 4, "column": 1, "level": "error",
             "code": 1073, "message": "Couldn't parse this expression."},
            {"file": os.path.join(tree, "deploy.sh"), "line": 8, "column": 6, "level": "warning",
             "code": 2046, "message": "Quote this to prevent word splitting."},
            {"file": os.path.join(tree, "deploy.sh"), "line": 10, "column": 6, "level": "info",
             "code": 2086, "message": "Double quote to prevent globbing and word splitting."},
        ]
    }
    out = a.parse(subprocess.CompletedProcess(cmd, 1, json.dumps(sample), ""), "")
    assert [f.rule_id for f in out] == ["shellcheck.SC1073", "shellcheck.SC2046", "shellcheck.SC2086"]
    assert [f.severity for f in out] == [Severity.MEDIUM, Severity.LOW, Severity.INFO]
    assert out[1].line_number == 8 and out[1].references == ["https://www.shellcheck.net/wiki/SC2046"]
    assert out[1].tool_source == ["shellcheck"]


def test_run_skips_when_no_scripts():
    a = ShellCheckAdapter()
    got = asyncio.run(a.run(_make_tree(["main.py"])))
    assert got == [] and a.status["status"] == "skipped"


def test_run_end_to_end():
    tree = _make_tree(["build.sh"])
    sample = {"comments": [{"file": os.path.join(tree, "build.sh"), "line": 2, "level": "warning",
                            "code": 2046, "message": "Quote this to prevent word splitting."}]}

    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        return subprocess.CompletedProcess(cmd, 1, json.dumps(sample), "")

    with mock.patch("tools.adapters.base.resolve", return_value="shellcheck.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", fake_run):
        a = ShellCheckAdapter()
        got = asyncio.run(a.run(tree))
    assert len(got) == 1 and got[0].rule_id == "shellcheck.SC2046" and a.status["status"] == "ok"


if __name__ == "__main__":
    test_registration_and_discovery()
    test_cmd_and_parse()
    test_run_skips_when_no_scripts()
    test_run_end_to_end()
    print("shellcheck adapter: ok")
