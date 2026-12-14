"""Hadolint / Checkov adapters on output shaped like the real tools."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tools.adapters.base as base
from scanners.data_types import Severity
from tools.adapters.checkov import CheckovAdapter
from tools.adapters.hadolint import HadolintAdapter, find_dockerfiles

HADO = [{"code": "DL3020", "column": 1, "file": "/p/Dockerfile", "level": "error", "line": 3, "message": "Use COPY instead of ADD for files and folders"},
        {"code": "DL3007", "column": 1, "file": "/p/Dockerfile", "level": "warning", "line": 1, "message": "Using latest is prone to errors"},
        {"code": "DL3015", "column": 1, "file": "/p/Dockerfile", "level": "info", "line": 2, "message": "Avoid additional packages"}]


def failed(cid, name, path, rng):
    return {"check_id": cid, "check_name": name, "file_path": "/" + os.path.basename(path), "file_abs_path": path,
            "file_line_range": rng, "resource": "aws_s3_bucket.b", "guideline": "https://docs.example/" + cid}


CHECKOV = [{"check_type": "terraform", "results": {"failed_checks": [
    failed("CKV_AWS_20", "S3 Bucket has an ACL defined which allows public READ access.", "/p/main.tf", [1, 4]),
    failed("CKV_AWS_21", "Ensure all data stored in the S3 bucket have versioning enabled", "/p/main.tf", [1, 4])]}},
    {"check_type": "dockerfile", "results": {"failed_checks": []}}]


def parse(adapter, stdout):
    return adapter.parse(subprocess.CompletedProcess([], 1, stdout, ""), ".")


def test_hadolint_parse():
    a, b, c = parse(HadolintAdapter(), json.dumps(HADO))
    assert (a.severity, b.severity, c.severity) == (Severity.MEDIUM, Severity.LOW, Severity.INFO)
    assert a.location == "/p/Dockerfile:3" and a.title.endswith("(DL3020)") and a.tool_source == ["hadolint"]
    assert parse(HadolintAdapter(), "") == []


def test_hadolint_finds_dockerfiles_and_skips_when_none():
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "svc"))
        os.makedirs(os.path.join(d, "node_modules"))
        for rel in ("Dockerfile", "svc/Dockerfile.prod", "svc/app.dockerfile", "svc/notes.txt", "node_modules/Dockerfile"):
            open(os.path.join(d, rel), "w").write("FROM x\n")
        assert sorted(os.path.relpath(f, d).replace("\\", "/") for f in find_dockerfiles(d)) == \
            ["Dockerfile", "svc/Dockerfile.prod", "svc/app.dockerfile"]
        a = HadolintAdapter()
        assert a.applies(d) and a.build_cmd("hadolint", d, ".")[-3:] == a._files[-3:]
        empty = os.path.join(d, "svc", "empty")
        os.makedirs(empty)
        assert not HadolintAdapter().applies(empty)


def test_checkov_parse_and_cwd():
    a = CheckovAdapter()
    cmd = a.build_cmd("checkov", r"C:\src", ".")
    assert a.cwd == r"C:\src" and "--skip-download" in cmd and cmd[cmd.index("-d") + 1] == r"C:\src"
    f1, f2 = parse(a, json.dumps(CHECKOV))
    assert f1.severity == Severity.MEDIUM and f2.severity == Severity.LOW
    assert f1.location == "/p/main.tf:1" and f1.title.endswith("(CKV_AWS_20)") and f1.references == ["https://docs.example/CKV_AWS_20"]
    assert parse(a, json.dumps({"check_type": "terraform", "results": {"failed_checks": []}})) == []  # single-dict form
    assert parse(a, json.dumps({"passed": 0, "failed": 0, "resource_count": 0})) == []  # folder without IaC files
    # empty stdout on exit 0 (no IaC files) is clean; empty stdout on exit 1 surfaces stderr instead of JSON error
    assert a.parse(subprocess.CompletedProcess([], 0, "", ""), ".") == []
    assert parse(a, "2026-01-01 WARN banner\n" + json.dumps({"passed": 0, "failed": 0})) == []
    try:
        a.parse(subprocess.CompletedProcess([], 1, "", "ModuleNotFoundError: No module named 'checkov'"), ".")
        raise AssertionError("expected ToolError")
    except base.ToolError as e:
        assert "No module named 'checkov'" in str(e), str(e)


def test_missing_tool_is_reported_not_silent():
    real = base.resolve
    base.resolve = lambda spec: None
    try:
        a = CheckovAdapter()
        assert asyncio.run(a.run(".")) == [] and a.status["status"] == "missing"
    finally:
        base.resolve = real


if __name__ == "__main__":
    for t in (test_hadolint_parse, test_hadolint_finds_dockerfiles_and_skips_when_none,
              test_checkov_parse_and_cwd, test_missing_tool_is_reported_not_silent):
        t()
    print("all ok")
