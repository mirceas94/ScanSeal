"""Tests for the checkdmarc adapter (no DNS calls or binary required)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from scanners.scan_config import ScanConfig
from tools import binpath
from tools.adapters import ADAPTERS
from tools.adapters.checkdmarc import CheckdmarcAdapter
from tools.registry import BY_NAME


def test_registration_and_passive_profile():
    spec = BY_NAME["checkdmarc"]
    assert ADAPTERS["checkdmarc"] is CheckdmarcAdapter
    assert spec.phase == "network" and spec.active is False and spec.pip == spec.name == spec.exe
    assert binpath._EXTRA["checkdmarc"]
    # Passive tool: runs even in Quick profile
    assert CheckdmarcAdapter().enabled(ScanConfig(target_url="https://example.com", profile="quick"))


def test_applies_skips_loopback_and_ips():
    a = CheckdmarcAdapter()
    assert a.applies("https://example.com/login")
    assert a.applies("http://app.example.co.uk:8080")
    assert not a.applies("http://localhost:3000")
    assert not a.applies("http://sub.localhost:3000")
    assert not a.applies("http://127.0.0.1:8080")
    assert not a.applies("http://[::1]:8080")
    assert not a.applies("http://192.168.1.10/")
    assert not a.applies("C:/src/project")


def test_parse_weak_email_posture():
    a = CheckdmarcAdapter()
    with tempfile.TemporaryDirectory() as wd:
        cmd = a.build_cmd("checkdmarc.exe", "https://example.com/app", wd)
        assert cmd[-1] == "example.com" and "--check-mx-tls" not in cmd

        report = {
            "domain": "example.com",
            "dnssec": False,
            "mx": {"hosts": [{"hostname": "mail.example.com", "preference": 10}]},
            "spf": {"record": "v=spf1 +all", "valid": True, "parsed": {"all": "pass"}, "warnings": []},
            "dmarc": {
                "record": "v=DMARC1; p=none;",
                "valid": True,
                "tags": {"p": {"value": "none"}, "sp": {"value": "none"}},
                "warnings": ["No rua tag specified"],
            },
            "mta_sts": {"valid": False, "error": "No _mta-sts TXT record found"},
        }
        with open(a._out, "w", encoding="utf-8") as fh:
            json.dump(report, fh)
        out = a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd)
        by_rule = {f.rule_id: f for f in out}
        assert "checkdmarc.spf-pass-all" in by_rule and by_rule["checkdmarc.spf-pass-all"].severity == Severity.HIGH
        assert "checkdmarc.dmarc-policy-none" in by_rule and by_rule["checkdmarc.dmarc-policy-none"].severity == Severity.MEDIUM
        assert "checkdmarc.dmarc-warnings" in by_rule and by_rule["checkdmarc.dmarc-warnings"].severity == Severity.LOW
        assert "checkdmarc.mta-sts-missing" in by_rule and by_rule["checkdmarc.mta-sts-missing"].severity == Severity.INFO
        assert "checkdmarc.dnssec-disabled" in by_rule and by_rule["checkdmarc.dnssec-disabled"].severity == Severity.INFO


def test_parse_missing_records_and_strong_domain():
    a = CheckdmarcAdapter()
    with tempfile.TemporaryDirectory() as wd:
        cmd = a.build_cmd("checkdmarc.exe", "https://secure.example.com", wd)
        strong = {
            "domain": "secure.example.com",
            "dnssec": True,
            "mx": {"hosts": []},
            "spf": {"record": "v=spf1 -all", "valid": True, "parsed": {"all": "fail"}, "warnings": []},
            "dmarc": {"record": "v=DMARC1; p=reject;", "valid": True,
                      "tags": {"p": {"value": "reject"}, "sp": {"value": "reject"}}, "warnings": []},
            "mta_sts": {"valid": False, "error": "No policy"},
        }
        with open(a._out, "w", encoding="utf-8") as fh:
            json.dump(strong, fh)
        assert a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd) == []

        missing = {
            "domain": "secure.example.com",
            "dnssec": True,
            "mx": {"hosts": []},
            "spf": {"record": None, "valid": False, "error": "secure.example.com does not have an SPF TXT record"},
            "dmarc": {"record": None, "valid": False, "error": "No DMARC record found"},
        }
        with open(a._out, "w", encoding="utf-8") as fh:
            json.dump(missing, fh)
        out = a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd)
        assert {f.rule_id for f in out} == {"checkdmarc.spf-missing", "checkdmarc.dmarc-missing"}


def test_run_skipped_on_localhost():
    a = CheckdmarcAdapter()
    got = asyncio.run(a.run("http://127.0.0.1:8080"))
    assert got == [] and a.status["status"] == "skipped"


if __name__ == "__main__":
    test_registration_and_passive_profile()
    test_applies_skips_loopback_and_ips()
    test_parse_weak_email_posture()
    test_parse_missing_records_and_strong_domain()
    test_run_skipped_on_localhost()
    print("checkdmarc adapter: ok")
