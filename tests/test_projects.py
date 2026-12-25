"""Saved Projects / scan presets (§4.1) and legacy-database migrations."""
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.history import ScanHistory

F = lambda i, sev="High", loc="x": {"id": i, "severity": sev, "title": "t" + i, "location": loc}


def raises_value_error(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_legacy_db_migrates():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "old.db"
        with closing(sqlite3.connect(db)) as c, c:
            c.executescript(
                """
                CREATE TABLE scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, started REAL NOT NULL, finished REAL,
                    target_url TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '',
                    profile TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running',
                    total INTEGER NOT NULL DEFAULT 0, counts TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE findings (
                    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    finding_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
                    location TEXT, data TEXT NOT NULL, PRIMARY KEY (scan_id, finding_id)
                );
                CREATE TABLE suppressions (
                    target_url TEXT NOT NULL, source_path TEXT NOT NULL, finding_id TEXT NOT NULL,
                    status TEXT NOT NULL, reason TEXT NOT NULL, created REAL NOT NULL, expires REAL,
                    PRIMARY KEY (target_url, source_path, finding_id)
                );
                INSERT INTO scans (started, finished, target_url, source_path, profile, status, total, counts)
                VALUES (100, 200, 'http://old', '', 'quick', 'complete', 1, '{"High": 1}');
                INSERT INTO findings VALUES (1, 'OLD-1', 'High', 'old finding', 'a.py:1', '{"id":"OLD-1","severity":"High","title":"old finding","location":"a.py:1"}');
                INSERT INTO suppressions VALUES ('http://old', '', 'OLD-1', 'accepted', 'legacy', 150, NULL);
                """)
        h = ScanHistory(db)
        with closing(sqlite3.connect(db)) as c:
            scan_cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
            sup_cols = {r[1] for r in c.execute("PRAGMA table_info(suppressions)")}
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            indexes = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='index'")}
        assert {"project_id", "exclude_paths", "excluded_count", "tools"} <= scan_cols
        assert {"fingerprint", "title", "severity"} <= sup_cols
        assert "projects" in tables
        assert "idx_scans_project" in indexes and "idx_suppressions_target" in indexes
        scans = h.list_scans()
        assert len(scans) == 1 and scans[0]["project_id"] is None and scans[0]["exclude_paths"] == []
        assert scans[0]["excluded_count"] == 0 and scans[0]["counts"] == {"High": 1}
        sups = h.list_suppressions()
        assert len(sups) == 1 and sups[0]["finding_id"] == "OLD-1" and sups[0]["fingerprint"] is None
        assert sups[0]["status"] == "accepted" and sups[0]["expired"] is False
        # suppressing on the migrated database stores fingerprint/title/severity columns
        assert h.suppress(1, "OLD-1", "false_positive", "still valid")
        row = next(s for s in h.list_suppressions() if s["status"] == "false_positive")
        assert row["title"] == "old finding" and row["severity"] == "High"
        ScanHistory(db)  # opening twice is fine


def test_project_crud_and_validation():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        p = h.create_project({"name": "  Shop API  "})
        assert p["name"] == "Shop API" and p["profile"] == "standard"
        assert p["target_url"] == "" and p["source_path"] == "" and p["repo_url"] == ""
        assert p["shallow"] is False and p["licenses"] is False
        assert p["scope"] == [] and p["tools"] == {}
        assert p["scan_count"] == 0 and p["last_scan_at"] is None
        assert p["created"] > 0 and p["updated"] >= p["created"]

        full = h.create_project({
            "name": "Internal App", "target_url": "https://app.example", "source_path": "C:\\src\\app",
            "repo_url": "https://github.com/org/app", "shallow": True, "profile": "deep",
            "api_spec": "openapi.yaml", "graphql_url": "https://app.example/graphql",
            "scope": ["*.example", "api.example"], "tools": {"semgrep": True}, "licenses": True,
        })
        assert full["shallow"] is True and full["licenses"] is True and full["profile"] == "deep"
        assert full["scope"] == ["*.example", "api.example"] and full["tools"] == {"semgrep": True}

        # validation
        raises_value_error(h.create_project, {"name": ""})
        raises_value_error(h.create_project, {"name": "   "})
        raises_value_error(h.create_project, {})
        raises_value_error(h.create_project, {"name": "Bad Profile", "profile": "nope"})
        raises_value_error(h.create_project, {"name": "With Auth", "auth": {"header": "x"}})
        raises_value_error(h.create_project, {"name": "With Authorized", "authorized": True})
        raises_value_error(h.create_project, {"name": "With Auth2", "Auth": "secret"})
        raises_value_error(h.create_project, {"name": "Bad Scope", "scope": "not-a-list"})
        raises_value_error(h.create_project, {"name": "Bad Tools", "tools": []})
        # duplicate name is a clean ValueError, not sqlite3.IntegrityError
        raises_value_error(h.create_project, {"name": "Shop API"})

        # update
        upd = h.update_project(p["id"], {
            "target_url": "http://127.0.0.1:9000", "profile": "quick", "shallow": True,
            "scope": ["/api"], "tools": {"zap": False},
        })
        assert upd["target_url"] == "http://127.0.0.1:9000" and upd["profile"] == "quick"
        assert upd["shallow"] is True and upd["scope"] == ["/api"] and upd["tools"] == {"zap": False}
        assert upd["updated"] >= p["updated"]
        assert h.update_project(9999, {"name": "ghost"}) is None
        raises_value_error(h.update_project, p["id"], {"profile": "bogus"})
        raises_value_error(h.update_project, p["id"], {"name": ""})
        raises_value_error(h.update_project, p["id"], {"authorized": True})
        raises_value_error(h.update_project, p["id"], {"name": "Internal App"})  # duplicate other project

        # list ordering: updated DESC, then name ASC
        updated_limited = h.update_project(full["id"], {"target_url": "http://changed"})
        names = [x["name"] for x in h.list_projects()]
        assert names[0] == "Internal App" and names[1] == "Shop API"
        assert updated_limited["target_url"] == "http://changed"
        # force equal updated timestamps to test name ordering
        same = time.time()
        with closing(sqlite3.connect(Path(d) / "h.db")) as c, c:
            c.execute("UPDATE projects SET updated=?", (same,))
        assert [x["name"] for x in h.list_projects()] == ["Internal App", "Shop API"]
        assert h.get_project(9999) is None

        # delete
        assert h.delete_project(full["id"]) is True
        assert h.delete_project(full["id"]) is False
        assert [x["name"] for x in h.list_projects()] == ["Shop API"]


def test_project_scans_previous_and_delete_set_null():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        p = h.create_project({"name": "Local", "target_url": "http://127.0.0.1:8000", "source_path": "/src"})
        other_p = h.create_project({"name": "Other", "target_url": "http://127.0.0.1:8000", "source_path": "/src"})

        a = h.start_scan("http://127.0.0.1:8000", "/src", "standard", project_id=p["id"])
        h.finish_scan(a, [F("1")], tools=[{"tool": "semgrep", "status": "ok"}],
                      exclude_paths=["vendor/**", "node_modules/**"], excluded_count=7)
        time.sleep(0.02)
        failed = h.start_scan("http://127.0.0.1:8000", "/src", "standard", project_id=p["id"])
        h.finish_scan(failed, [], "failed")
        time.sleep(0.02)
        # same project, different port (target URL changed) -> still linked as the previous scan
        b = h.start_scan("http://127.0.0.1:8001", "/src", "standard", project_id=p["id"])
        h.finish_scan(b, [F("2")], tools=[{"tool": "semgrep", "status": "ok"}])
        assert h.previous_scan_id(b) == a, "project match wins across a port change and skips failed scans"
        assert h.previous_scan_id(a) is None

        # scans without project_id fall back to target_url + source_path
        time.sleep(0.02)
        c = h.start_scan("http://127.0.0.1:8000", "/src", "quick")
        h.finish_scan(c, [])
        time.sleep(0.02)
        d2 = h.start_scan("http://127.0.0.1:8000", "/src", "quick")
        h.finish_scan(d2, [])
        assert h.previous_scan_id(d2) == c, "NULL project id falls back to target+source"
        # a project scan with no earlier scan of that project falls back to target+source too
        time.sleep(0.02)
        e = h.start_scan("http://127.0.0.1:8000", "/src", "quick", project_id=other_p["id"])
        h.finish_scan(e, [])
        assert h.previous_scan_id(e) == d2

        # exclude metadata round-trips
        got = h.get_scan(a)
        assert got["exclude_paths"] == ["vendor/**", "node_modules/**"] and got["excluded_count"] == 7
        assert got["project_id"] == p["id"]
        assert h.list_scans(project_id=p["id"])[0]["id"] == b
        assert h.list_scans(target_url="http://127.0.0.1:8000")[0]["id"] == e

        # project stats
        proj = h.get_project(p["id"])
        assert proj["scan_count"] == 3 and proj["last_scan_at"] >= got["started"]
        assert h.create_project({"name": "Empty"})["scan_count"] == 0

        # deleting a project keeps its scans with project_id = NULL
        assert h.delete_project(p["id"]) is True
        for sid in (a, failed, b):
            scan = h.get_scan(sid)
            assert scan is not None and scan["project_id"] is None
        assert h.list_scans(project_id=p["id"]) == []
        assert [s["id"] for s in h.list_scans() if s["id"] in (a, failed, b)]


if __name__ == "__main__":
    test_legacy_db_migrates()
    test_project_crud_and_validation()
    test_project_scans_previous_and_delete_set_null()
    print("ok")
