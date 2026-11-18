"""TruffleHog / Dalfox adapters on output shaped like the real tools."""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.dalfox import DalfoxAdapter
from tools.adapters.trufflehog import TrufflehogAdapter, mask

TOKEN = "ghp_" + "x" * 36  # fake: obviously not a real token, so secret scanners ignore it
TH = {"SourceMetadata": {"Data": {"Filesystem": {"file": "/src/app/.env", "line": 3}}}, "DetectorName": "Github",
      "DetectorDescription": "GitHub PATs access repositories.", "Verified": False, "Raw": TOKEN,
      "ExtraData": {"rotation_guide": "https://howtorotate.com/docs/tutorials/github/"}}
URL = "http://127.0.0.1:8766/search?q=%3Csvg%20onload%3Dalert%281%29%3E"
DX = {"findings": [
    {"type": "V", "severity": "High", "cwe": "CWE-79", "data": URL, "param": "q", "method": "GET",
     "payload": "<svg onload=alert(1)>", "detection_method": "reflection", "message_str": "Triggered XSS Payload"},
    {"type": "R", "severity": "Medium", "cwe": "CWE-79", "data": "http://127.0.0.1:8766/user?id=1", "param": "id",
     "method": "GET", "payload": "dlx123", "detection_method": "reflection"}], "meta": {}}


def th(*lines):
    return TrufflehogAdapter().parse(subprocess.CompletedProcess([], 0, "\n".join(lines) + "\n", ""), ".")


def dx(data):
    a = DalfoxAdapter()
    with tempfile.TemporaryDirectory() as d:
        a.build_cmd("dalfox", URL, d)
        if data is not None:
            open(a._out, "w").write(json.dumps(data))
        return a.parse(subprocess.CompletedProcess([], 1, "", ""), d)


def test_trufflehog_parse_and_secret_never_leaks():
    f, = th(json.dumps(TH), "not json", json.dumps({"log": "x"}))
    assert f.severity == Severity.HIGH and f.cwe_ids == ["CWE-798"] and f.location == "/src/app/.env:3"
    assert f.title == "Hardcoded secret: Github" and f.tool_source == ["trufflehog"]
    blob = json.dumps(f.to_dict())
    assert TOKEN not in blob and TOKEN[4:] not in blob and "ghp_********" in blob
    assert mask("short") == "********" and mask("") == "********"


def test_trufflehog_cmd_never_verifies():
    c = TrufflehogAdapter().build_cmd("trufflehog", "/src", tempfile.gettempdir())
    assert "--no-verification" in c and "--no-update" in c and c[1] == "filesystem"


def test_trufflehog_merges_with_other_secret_scanner():
    other = Finding(id="", severity=Severity.HIGH, type="Hardcoded GitHub token", location="/src/app/.env:3",
                    tool_source=["Gitleaks"], cwe_ids=["CWE-798"])
    n = FindingNormalizer()
    n.add(other, "sast")
    n.add(th(json.dumps(TH))[0], "sast")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"Gitleaks", "trufflehog"}


def test_dalfox_parse():
    v, r = dx(DX)
    assert v.severity == Severity.HIGH and v.title == "Cross-site scripting (XSS)" and v.cwe_ids == ["CWE-79"]
    assert v.location == "http://127.0.0.1:8766/search (param: q)"  # payload stripped from the location
    assert r.severity == Severity.LOW and r.title.startswith("Input reflected")
    assert dx(None) == [] and dx({"findings": []}) == []


def test_dalfox_merges_with_zap_xss():
    zap = Finding(id="", severity=Severity.HIGH, type="Cross Site Scripting (Reflected)",
                  location="http://127.0.0.1:8766/search (param: q)", tool_source=["ZAP"], cwe_ids=["CWE-79"])
    n = FindingNormalizer()
    n.add(zap, "dast")
    n.add(dx(DX)[0], "dast")
    assert len(n.findings) == 1 and set(n.findings[0].tool_source) == {"ZAP", "dalfox"}


def test_dalfox_cmd_no_blind_callbacks():
    from types import SimpleNamespace
    std = DalfoxAdapter(SimpleNamespace(profile="standard")).build_cmd("dalfox", URL, ".")
    deep = DalfoxAdapter(SimpleNamespace(profile="deep")).build_cmd("dalfox", URL, ".")
    assert std[:3] == ["dalfox", "scan", URL] and "--deep-scan" not in std and "--deep-scan" in deep
    assert not any(a in ("-b", "--blind") or a.startswith("--blind") for a in std + deep)


if __name__ == "__main__":
    for t in (test_trufflehog_parse_and_secret_never_leaks, test_trufflehog_cmd_never_verifies,
              test_trufflehog_merges_with_other_secret_scanner, test_dalfox_parse, test_dalfox_merges_with_zap_xss,
              test_dalfox_cmd_no_blind_callbacks):
        t()
    print("all ok")
