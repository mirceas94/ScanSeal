"""Tests for Settings backend endpoints: /api/system, /api/app/latest, /api/history/prune, /api/system/open-data-dir."""
import json
import os
import sqlite3
import sys
import tempfile
import time
import urllib.error
from contextlib import closing
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient

from backend import APP_REPO, APP_VERSION, latest, server
from backend.server import create_app
from scanners.history import ScanHistory

TOKEN = "t" * 24
AUTH = {"Authorization": f"Bearer {TOKEN}"}
ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_ui_package():
    import re
    pkg = json.loads((ROOT / "ui" / "package.json").read_text(encoding="utf-8"))
    assert APP_VERSION == pkg["version"], f"backend {APP_VERSION} != ui {pkg['version']}"
    iss = (ROOT / "packaging" / "installer.iss").read_text(encoding="utf-8")
    m = re.search(r'#define\s+AppVersion\s+"([^"]+)"', iss)
    assert m and m.group(1) == APP_VERSION, "installer.iss AppVersion out of sync"


def test_system_info_and_auth():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "history.db"
        h = ScanHistory(db)
        sid = h.start_scan("http://127.0.0.1:8000", "", "quick")
        h.finish_scan(sid, [{"id": "1", "severity": "Low", "title": "t", "location": "x"}])

        c = TestClient(create_app(TOKEN, history_db=db), base_url="http://127.0.0.1")
        assert c.get("/api/system").status_code == 401
        r = c.get("/api/system", headers=AUTH)
        assert r.status_code == 200
        data = r.json()
        assert data["version"] == APP_VERSION
        assert data["license"] == "MIT"
        assert data["repo_url"] == f"https://github.com/{APP_REPO}"
        assert data["scan_count"] == 1
        assert data["db_bytes"] > 0
        assert Path(data["data_dir"]) == Path(d)


def test_app_latest_check():
    # Outdated release
    payload = json.dumps({
        "tag_name": "v9.9.9",
        "html_url": f"https://github.com/{APP_REPO}/releases/tag/v9.9.9",
        "published_at": "2026-12-01T00:00:00Z",
    }).encode()
    res = latest.check_app("0.3.0", get=lambda _u: payload)
    assert res["outdated"] is True and res["latest"] == "v9.9.9"
    assert res["release_url"].endswith("/releases/tag/v9.9.9")

    # Untrusted html_url falls back to fixed repo releases page
    evil = json.dumps({"tag_name": "v0.3.0", "html_url": "https://evil.example/download"}).encode()
    res2 = latest.check_app("0.3.0", get=lambda _u: evil)
    assert res2["outdated"] is False
    assert res2["release_url"] == f"https://github.com/{APP_REPO}/releases"

    # 404 (no published releases yet)
    def not_found(url):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    res404 = latest.check_app("0.3.0", get=not_found)
    assert res404["outdated"] is False and "No published" in (res404["error"] or "")

    # Network failure
    def offline(_u):
        raise OSError("offline")

    res_off = latest.check_app("0.3.0", get=offline)
    assert res_off["outdated"] is None and res_off["error"]

    # Route requires token and refuses GET
    with tempfile.TemporaryDirectory() as d:
        c = TestClient(create_app(TOKEN, history_db=Path(d) / "h.db"), base_url="http://127.0.0.1")
        assert c.post("/api/app/latest").status_code == 401
        assert c.get("/api/app/latest", headers=AUTH).status_code in (404, 405)
        real = latest.check_app
        try:
            latest.check_app = lambda cur=APP_VERSION, get=None: {"current": cur, "latest": "v0.3.0", "outdated": False, "release_url": "", "published_at": None, "error": None}
            r = c.post("/api/app/latest", headers=AUTH)
            assert r.status_code == 200 and r.json()["current"] == APP_VERSION
        finally:
            latest.check_app = real


def test_history_prune_dry_run_and_delete():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        h = ScanHistory(db)
        old_id = h.start_scan("http://127.0.0.1:8000", "", "quick")
        h.finish_scan(old_id, [{"id": "old-1", "severity": "High", "title": "old", "location": "a"}])
        new_id = h.start_scan("http://127.0.0.1:8000", "", "quick")
        h.finish_scan(new_id, [{"id": "new-1", "severity": "Low", "title": "new", "location": "b"}])

        # Backdate old_id to 45 days ago
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.execute("UPDATE scans SET started=?, finished=? WHERE id=?", (time.time() - 45 * 86400, time.time() - 45 * 86400, old_id))

        c = TestClient(create_app(TOKEN, history_db=db), base_url="http://127.0.0.1")
        assert c.post("/api/history/prune", json={"older_than_days": 30}).status_code == 401
        assert c.post("/api/history/prune", headers=AUTH, json={"older_than_days": 0}).status_code == 422
        assert c.post("/api/history/prune", headers=AUTH, json={"older_than_days": 30, "extra": 1}).status_code == 422

        dry = c.post("/api/history/prune", headers=AUTH, json={"older_than_days": 30, "dry_run": True})
        assert dry.status_code == 200
        assert dry.json()["would_delete"] == 1 and dry.json()["deleted"] == 0 and dry.json()["remaining"] == 2

        # Never delete excluded (running) scan
        assert h.prune_scans(30, exclude_scan_id=old_id, dry_run=False) == 0

        real = c.post("/api/history/prune", headers=AUTH, json={"older_than_days": 30, "dry_run": False})
        assert real.status_code == 200
        assert real.json()["deleted"] == 1 and real.json()["remaining"] == 1
        assert h.get_scan(old_id) is None and h.get_scan(new_id) is not None


def test_open_data_dir_route():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        opened = []
        real_open = server._open_folder
        try:
            server._open_folder = lambda p: opened.append(p)
            c = TestClient(create_app(TOKEN, history_db=db), base_url="http://127.0.0.1")
            assert c.post("/api/system/open-data-dir").status_code == 401
            r = c.post("/api/system/open-data-dir", headers=AUTH)
            assert r.status_code == 200 and r.json()["opened"] is True
            assert opened == [Path(d)]
        finally:
            server._open_folder = real_open


if __name__ == "__main__":
    test_version_matches_ui_package()
    test_system_info_and_auth()
    test_app_latest_check()
    test_history_prune_dry_run_and_delete()
    test_open_data_dir_route()
    print("all ok")
