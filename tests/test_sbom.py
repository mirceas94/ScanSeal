"""SBOM export tests using Syft."""
import os
import sys
import json
import tempfile
import subprocess

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scanners.sbom as sb


def test_syft_missing():
    old_which = sb.which
    sb.which = lambda name: None
    try:
        sb.write_sbom(".", "out.json")
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "winget install Anchore.Syft" in str(e)
    finally:
        sb.which = old_which


def test_source_folder_missing():
    old_which = sb.which
    sb.which = lambda name: "syft"
    try:
        sb.write_sbom("/nonexistent/folder", "out.json")
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "Source folder not found" in str(e)
    finally:
        sb.which = old_which


def test_successful_run_with_fake_run_cmd():
    old_which = sb.which
    old_run_cmd = sb.run_cmd
    abs_path = os.path.abspath(".")

    def fake_run_cmd(cmd, ctx=None, timeout=None):
        assert cmd[0] == "syft"
        assert cmd[1] == f"dir:{abs_path}"
        assert cmd[2] == "-o"
        assert cmd[3].startswith("cyclonedx-json=")
        out_path = cmd[3].split("=", 1)[1]
        data = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    sb.which = lambda name: "syft"
    sb.run_cmd = fake_run_cmd
    try:
        out = os.path.join(tempfile.gettempdir(), "test_sbom.json")
        sb.write_sbom(".", out)
        assert os.path.isfile(out)
        with open(out, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["bomFormat"] == "CycloneDX"
    finally:
        sb.which = old_which
        sb.run_cmd = old_run_cmd


def test_returncode_nonzero():
    old_which = sb.which
    old_run_cmd = sb.run_cmd
    sb.which = lambda name: "syft"
    sb.run_cmd = lambda cmd, ctx=None, timeout=None: subprocess.CompletedProcess(cmd, 1, "", "boom")
    try:
        sb.write_sbom(".", "out.json")
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "boom" in str(e)
    finally:
        sb.which = old_which
        sb.run_cmd = old_run_cmd


def test_no_file_written():
    old_which = sb.which
    old_run_cmd = sb.run_cmd
    abs_path = os.path.abspath(".")

    def fake_run_cmd(cmd, ctx=None, timeout=None):
        out_path = cmd[3].split("=", 1)[1]
        data = {"bomFormat": "SPDX", "version": "2.3"}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return subprocess.CompletedProcess(cmd, 0, "", "")

    sb.which = lambda name: "syft"
    sb.run_cmd = fake_run_cmd
    try:
        sb.write_sbom(".", "out.json")
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "not a CycloneDX" in str(e)
    finally:
        sb.which = old_which
        sb.run_cmd = old_run_cmd


def test_real_run_when_syft_is_available():
    from tools.binpath import which
    if not which("syft"):
        return

    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "test_sbom.json")
        sb.write_sbom("scanners", out)
        with open(out, "r", encoding="utf-8") as f:
            data = json.load(f)
        assert data["bomFormat"] == "CycloneDX"


def test_timeout_becomes_sbom_error():
    import subprocess, tempfile
    old_w, old_r = sb.which, sb.run_cmd
    sb.which = lambda n: "syft"
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("syft", 1)
    sb.run_cmd = boom
    try:
        with tempfile.TemporaryDirectory() as d:
            sb.write_sbom(d, d + "/o.json", timeout=1)
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "did not finish" in str(e)
    finally:
        sb.which, sb.run_cmd = old_w, old_r


def test_not_cyclonedx_is_rejected():
    old_w, old_r = sb.which, sb.run_cmd
    sb.which = lambda n: "syft"
    def fake(cmd, ctx=None, timeout=0):
        with open(cmd[3].split("=", 1)[1], "w") as f:
            json.dump({"bomFormat": "SPDX", "padding": "x" * 30}, f)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    sb.run_cmd = fake
    try:
        with tempfile.TemporaryDirectory() as d:
            sb.write_sbom(d, os.path.join(d, "o.json"))
        raise AssertionError("no error")
    except sb.SbomError as e:
        assert "not a CycloneDX" in str(e)
    finally:
        sb.which, sb.run_cmd = old_w, old_r


if __name__ == "__main__":
    test_syft_missing()
    test_source_folder_missing()
    test_successful_run_with_fake_run_cmd()
    test_returncode_nonzero()
    test_no_file_written()
    test_real_run_when_syft_is_available()
    test_timeout_becomes_sbom_error()
    test_not_cyclonedx_is_rejected()
    print("all ok")
