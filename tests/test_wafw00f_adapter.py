"""Tests for the WAFW00F adapter (no binary required)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from scanners.scan_config import ScanConfig
from tools import binpath
from tools.adapters import ADAPTERS
from tools.adapters.wafw00f import Wafw00fAdapter
from tools.registry import BY_NAME


def test_registration_and_profile():
    spec = BY_NAME["wafw00f"]
    assert ADAPTERS["wafw00f"] is Wafw00fAdapter
    assert spec.phase == "network" and spec.active is True and spec.pip == spec.name == spec.exe
    assert binpath._EXTRA["wafw00f"]
    assert not Wafw00fAdapter().enabled(ScanConfig(target_url="https://example.com", profile="quick"))
    assert Wafw00fAdapter().enabled(ScanConfig(target_url="https://example.com", profile="standard"))


def test_applies():
    a = Wafw00fAdapter()
    assert a.applies("https://example.com")
    assert a.applies("http://127.0.0.1:8080")
    assert not a.applies("C:/src/project")


def test_parse_detected_and_clean():
    a = Wafw00fAdapter()
    with tempfile.TemporaryDirectory() as wd:
        cmd = a.build_cmd("wafw00f.exe", "https://example.com", wd)
        assert cmd[:2] == ["wafw00f.exe", "https://example.com"]
        assert "-f" in cmd and "json" in cmd and "--no-colors" in cmd

        payload = [
            {"detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc.",
             "trigger_url": "https://example.com/?test=1", "url": "https://example.com"},
            {"detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc.",
             "trigger_url": "https://example.com/?test=2", "url": "https://example.com"},
        ]
        with open(a._out, "w", encoding="utf-8") as fh:
            json.dump(payload, fh)
        out = a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd)
        assert len(out) == 1
        f = out[0]
        assert f.severity == Severity.INFO
        assert "Cloudflare (Cloudflare Inc.)" in f.title
        assert f.tool_source == ["wafw00f"]
        assert f.rule_id == "wafw00f.detected"
        assert f.location == "https://example.com (param: waf)"

        # Clean (no WAF detected)
        with open(a._out, "w", encoding="utf-8") as fh:
            json.dump([{"detected": False, "firewall": "None", "manufacturer": "None", "url": "https://example.com"}], fh)
        assert a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd) == []


def test_run_end_to_end():
    async def fake_run(cmd, ctx, timeout=None, cwd=None, env=None):
        out_path = cmd[cmd.index("-o") + 1]
        with open(out_path, "w", encoding="utf-8") as fh:
            json.dump([{"detected": True, "firewall": "ModSecurity", "manufacturer": "Trustwave",
                        "url": "https://example.com", "trigger_url": "https://example.com/?x=1"}], fh)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    with mock.patch("tools.adapters.base.resolve", return_value="wafw00f.exe"), \
         mock.patch("tools.adapters.base.arun_cmd", fake_run):
        a = Wafw00fAdapter()
        got = asyncio.run(a.run("https://example.com"))
    assert len(got) == 1 and "ModSecurity" in got[0].title and a.status["status"] == "ok"


if __name__ == "__main__":
    test_registration_and_profile()
    test_applies()
    test_parse_detected_and_clean()
    test_run_end_to_end()
    print("wafw00f adapter: ok")
