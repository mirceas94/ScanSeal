"""PR4 (4.0-PR4): Zero-dep `.scanseal.toml` loader, security validation, CLI precedence, repo re-gating, and /api/config-preview."""
import asyncio
import os
import sys
import tempfile
import uuid
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend.cli import main as cli_main
from backend.server import create_app
from scanners import repo as repo_mod
from scanners.config_file import (
    CONFIG_FILENAME,
    MAX_CONFIG_BYTES,
    ConfigFileError,
    _is_within,
    discover_config,
    load_config_file,
)
from scanners.data_types import Finding, Severity
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.scan_config import ScanConfig

VALID_TOML = """
version = 1
profile = "standard"
fail_on = "medium"
licenses = true
scope = ["staging.example.com", "*.internal.example"]
exclude_paths = ["tests/fixtures/**", "vendor/**"]

[tools]
osv-scanner = true
feroxbuster = false
"""


def _lock():
    return f"Local\\ScanSeal.TestCfg.{uuid.uuid4().hex}"


def test_valid_toml_parses_all_fields():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / CONFIG_FILENAME
        p.write_text(VALID_TOML, encoding="utf-8")
        cfg = discover_config(d)
        assert cfg is not None
        assert cfg.version == 1
        assert cfg.profile == "standard"
        assert cfg.fail_on == "medium"
        assert cfg.licenses is True
        assert cfg.scope == ["staging.example.com", "*.internal.example"]
        assert cfg.exclude_paths == ["tests/fixtures/**", "vendor/**"]
        assert cfg.tools == {"osv-scanner": True, "feroxbuster": False}


def test_oversized_file_rejected():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / CONFIG_FILENAME
        p.write_text("# " + ("a" * (MAX_CONFIG_BYTES + 100)) + "\n", encoding="utf-8")
        try:
            discover_config(d)
            raise AssertionError("oversized config must be rejected")
        except ConfigFileError as e:
            assert "64 KB" in str(e) or str(MAX_CONFIG_BYTES) in str(e)


def test_symlink_and_prefix_escape_rejected():
    # Prefix trick: /tmp/repo2 must NOT match /tmp/repo
    with tempfile.TemporaryDirectory() as parent:
        r1 = Path(parent) / "repo"
        r2 = Path(parent) / "repo2"
        r1.mkdir()
        r2.mkdir()
        outside = r2 / "secret.toml"
        outside.write_text('profile = "quick"\n', encoding="utf-8")
        assert not _is_within(str(r1), str(outside))

        # Mocked realpath escape (works even on Windows without SeCreateSymbolicLinkPrivilege)
        inside_cfg = r1 / CONFIG_FILENAME
        inside_cfg.write_text('profile = "quick"\n', encoding="utf-8")
        real_fn = os.path.realpath

        inside_real = os.path.normcase(real_fn(str(inside_cfg)))

        def fake_realpath(path):
            if os.path.normcase(real_fn(path)) == inside_real:
                return real_fn(str(outside))
            return real_fn(path)

        with mock.patch("scanners.config_file.os.path.realpath", fake_realpath):
            try:
                discover_config(str(r1))
                raise AssertionError("symlink escape outside repo must be rejected")
            except ConfigFileError as e:
                assert "outside" in str(e)

        # Also test a real OS symlink if the environment permits creating symlinks
        link_path = r1 / "link.toml"
        try:
            os.symlink(str(outside), str(link_path))
        except (OSError, NotImplementedError):
            pass
        else:
            try:
                load_config_file(str(link_path), source_root=str(r1))
                raise AssertionError("real symlink escape must be rejected")
            except ConfigFileError:
                pass


def test_disallowed_keys_and_bad_values_rejected():
    bad_cases = [
        'authorized = true\n',
        'auth = { header = "Authorization: Bearer x" }\n',
        'target_url = "https://example.com"\n',
        'repo_url = "https://github.com/a/b"\n',
        'api_spec = "https://example.com/spec.json"\n',
        'unknown_key = 123\n',
        'version = 2\n',
        'version = true\n',
        'profile = "turbo"\n',
        'fail_on = "extreme"\n',
        'licenses = "yes"\n',
        'scope = ["-bad"]\n',
        'exclude_paths = ["--flag"]\n',
        '[tools]\nmadeup-tool = true\n',
        '[tools]\nsemgrep = false\n',  # non-switchable wired tool
        '[tools]\nsyft = true\n',      # SBOM exporter, not a toggleable scan tool
        '[tools]\nnuclei = "yes"\n',
        'not valid toml ===\n',
    ]
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / CONFIG_FILENAME
        for content in bad_cases:
            p.write_text(content, encoding="utf-8")
            try:
                discover_config(d)
                raise AssertionError(f"bad config accepted: {content!r}")
            except ConfigFileError:
                pass


def test_cli_precedence_and_no_config():
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "repo"
        src.mkdir()
        (src / CONFIG_FILENAME).write_text(VALID_TOML, encoding="utf-8")
        hdb = Path(d) / "h.db"
        edb = Path(d) / "e.db"
        ok = [{"tool": "semgrep", "status": "ok"}]

        captured = []

        def fake_scan(sev=()):
            def _run(cfg):
                captured.append(cfg)
                return "complete", [Finding(id="F0", severity=Severity(s), title="t") for s in sev], ok
            return _run

        # 1. Auto-loads .scanseal.toml: profile=standard, licenses=True, fail_on=medium, tools merged
        rc = cli_main(["--source", str(src)], fake_scan(["Medium"]), history_db=hdb, enrich_db=edb, lock_name=_lock())
        assert rc == 1, "fail_on=medium from .scanseal.toml must trigger exit 1 on Medium"
        c1 = captured[-1]
        assert c1.profile == "standard" and c1.licenses is True
        assert c1.scope == ["staging.example.com", "*.internal.example"]
        assert c1.tools == {"osv-scanner": True, "feroxbuster": False}

        # 2. Explicit CLI flags beat .scanseal.toml
        rc = cli_main(
            ["--source", str(src), "--profile", "deep", "--fail-on", "critical",
             "--disable", "osv-scanner", "--enable", "bandit", "--scope", "override.example"],
            fake_scan(["High"]), history_db=hdb, enrich_db=edb, lock_name=_lock(),
        )
        assert rc == 0, "CLI --fail-on critical overrides .scanseal.toml fail_on=medium"
        c2 = captured[-1]
        assert c2.profile == "deep" and c2.scope == ["override.example"]
        assert c2.tools["osv-scanner"] is False and c2.tools["feroxbuster"] is False and c2.tools["bandit"] is True

        # 3. --no-config ignores .scanseal.toml (even if broken!)
        (src / CONFIG_FILENAME).write_text("authorized = true\n", encoding="utf-8")
        assert cli_main(["--source", str(src)], fake_scan(), history_db=hdb, enrich_db=edb, lock_name=_lock()) == 2
        rc = cli_main(["--source", str(src), "--no-config"], fake_scan(["Medium"]), history_db=hdb, enrich_db=edb, lock_name=_lock())
        assert rc == 0 and captured[-1].profile == "quick" and captured[-1].licenses is False

        # 4. --config <path> loads explicit file
        ext = Path(d) / "custom.toml"
        ext.write_text('version = 1\nprofile = "deep"\nfail_on = "low"\n', encoding="utf-8")
        rc = cli_main(["--source", str(src), "--config", str(ext)], fake_scan(["Low"]), history_db=hdb, enrich_db=edb, lock_name=_lock())
        assert rc == 1 and captured[-1].profile == "deep"

        # 5. --config + --no-config refused
        assert cli_main(["--source", str(src), "--config", str(ext), "--no-config"], fake_scan(), lock_name=_lock()) == 2


def test_cloned_repo_config_reruns_authorization_gate():
    """If a cloned repo's .scanseal.toml enables an active tool against a remote target without --authorized, fail closed."""
    with tempfile.TemporaryDirectory() as d:
        def fake_clone(url, ctx, shallow=False):
            clone_dir = Path(tempfile.mkdtemp(prefix="sa-cfg-repo-"))
            (clone_dir / CONFIG_FILENAME).write_text('version = 1\n[tools]\nnuclei = true\n', encoding="utf-8")
            return clone_dir

        with mock.patch.object(repo_mod, "clone", fake_clone), \
             mock.patch("tools.binpath.which", lambda n: "git.exe" if n == "git" else None):
            cfg = ScanConfig(target_url="https://example.com", repo_url="https://github.com/octocat/hello-world", profile="quick")
            hdb = Path(d) / "h.db"
            orch = SecurityAgentOrchestrator(
                config=cfg, output_dir=Path(d) / "out", history_db=hdb,
                record_history=True, auto_repo_config=True,
            )
            try:
                asyncio.run(orch.run_full_scan())
                raise AssertionError("cloned repo enabling active tool on remote host without authorization must fail closed")
            except Exception as e:
                assert "Confirm you own it" in str(e) or "actively probes" in str(e), e
            from scanners.history import ScanHistory
            row = ScanHistory(hdb).get_scan(orch.scan_id)
            assert row is not None and row["status"] == "failed", f"history row must not stay stuck running: {row}"


def test_api_config_preview_endpoint():
    token = "t" * 24
    auth = {"Authorization": f"Bearer {token}"}
    with tempfile.TemporaryDirectory() as d:
        c = TestClient(create_app(token, history_db=Path(d) / "h.db"), base_url="http://127.0.0.1")

        # Requires auth token
        assert c.post("/api/config-preview", json={"source_path": d}).status_code == 401

        # Missing config -> found=False
        r = c.post("/api/config-preview", json={"source_path": d}, headers=auth)
        assert r.status_code == 200 and r.json() == {"found": False}

        # Non-existent dir -> found=False
        r = c.post("/api/config-preview", json={"source_path": str(Path(d) / "nope")}, headers=auth)
        assert r.status_code == 200 and r.json() == {"found": False}

        # Valid config -> found=True with parsed fields
        (Path(d) / CONFIG_FILENAME).write_text(VALID_TOML, encoding="utf-8")
        r = c.post("/api/config-preview", json={"source_path": d}, headers=auth)
        assert r.status_code == 200
        body = r.json()
        assert body["found"] is True and body["config"]["profile"] == "standard"
        assert body["config"]["tools"] == {"osv-scanner": True, "feroxbuster": False}

        # Invalid config -> found=True with error message
        (Path(d) / CONFIG_FILENAME).write_text("authorized = true\n", encoding="utf-8")
        r = c.post("/api/config-preview", json={"source_path": d}, headers=auth)
        assert r.status_code == 200 and r.json()["found"] is True and "authorized" in r.json()["error"]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("all ok")
