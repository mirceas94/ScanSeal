"""
Scan history (SQLite) and scan-to-scan diff
===========================================

One row per scan in `scans`, one row per normalized finding in `findings`.
Finding IDs are stable (see normalize.py), so diff(old, new) can report what is
new, fixed or unchanged between two scans of the same target.

Also stores saved projects (scan presets), suppressions (with line-drift
resilient fingerprints) and provides suppression-aware trend data.
"""

import json
import math
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import List, Optional

from scanners.normalize import finding_fingerprint
from scanners.scan_config import PROFILES

DEFAULT_DB = Path.home() / ".scanseal" / "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    target_url TEXT NOT NULL DEFAULT '',
    source_path TEXT NOT NULL DEFAULT '',
    repo_url TEXT NOT NULL DEFAULT '',
    shallow INTEGER NOT NULL DEFAULT 0,
    profile TEXT NOT NULL DEFAULT 'standard',
    api_spec TEXT NOT NULL DEFAULT '',
    graphql_url TEXT NOT NULL DEFAULT '',
    scope TEXT NOT NULL DEFAULT '[]',
    tools TEXT NOT NULL DEFAULT '{}',
    licenses INTEGER NOT NULL DEFAULT 0,
    created REAL NOT NULL,
    updated REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL NOT NULL, finished REAL,
    target_url TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running',
    total INTEGER NOT NULL DEFAULT 0, counts TEXT NOT NULL DEFAULT '{}',
    tools TEXT NOT NULL DEFAULT '[]',
    project_id INTEGER REFERENCES projects(id) ON DELETE SET NULL,
    exclude_paths TEXT NOT NULL DEFAULT '[]',
    excluded_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL,
    location TEXT, data TEXT NOT NULL,
    PRIMARY KEY (scan_id, finding_id)
);
CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target_url, source_path, started);
CREATE TABLE IF NOT EXISTS suppressions (
    target_url TEXT NOT NULL, source_path TEXT NOT NULL, finding_id TEXT NOT NULL,
    status TEXT NOT NULL, reason TEXT NOT NULL, created REAL NOT NULL, expires REAL,
    fingerprint TEXT, title TEXT, severity TEXT,
    PRIMARY KEY (target_url, source_path, finding_id)
);
"""

SUPPRESS_STATUSES = ("false_positive", "accepted")
SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_PROJECT_TEXT = ("target_url", "source_path", "repo_url", "api_spec", "graphql_url")
_AUTH_KEYS = {"auth", "authorized"}


def _json_load(raw, default):
    if raw is None or raw == "":
        return default
    try:
        value = json.loads(raw)
    except (TypeError, ValueError):
        return default
    return default if value is None else value


def _decode_scan(row) -> dict:
    d = dict(row)
    counts = _json_load(d.get("counts"), {})
    tools = _json_load(d.get("tools"), [])
    exclude_paths = _json_load(d.get("exclude_paths"), [])
    d["counts"] = counts if isinstance(counts, dict) else {}
    d["tools"] = tools if isinstance(tools, list) else []
    d["exclude_paths"] = exclude_paths if isinstance(exclude_paths, list) else []
    return d


def _decode_project(row) -> dict:
    d = dict(row)
    d["shallow"] = bool(d.get("shallow"))
    d["licenses"] = bool(d.get("licenses"))
    scope = _json_load(d.get("scope"), [])
    tools = _json_load(d.get("tools"), {})
    d["scope"] = scope if isinstance(scope, list) else []
    d["tools"] = tools if isinstance(tools, dict) else {}
    if "scan_count" in d:
        d["scan_count"] = int(d["scan_count"] or 0)
    if "last_scan_at" in d:
        d["last_scan_at"] = float(d["last_scan_at"]) if d["last_scan_at"] is not None else None
    return d


def _suppression_view(row) -> dict:
    return {"status": row["status"], "reason": row["reason"], "created": row["created"], "expires": row["expires"]}


def _finding_meta(row) -> tuple:
    """(fingerprint, title, severity) from a findings row (data JSON with column fallbacks)."""
    data = _json_load(row["data"], {})
    if not isinstance(data, dict):
        data = {}
    return finding_fingerprint(data), data.get("title") or row["title"], data.get("severity") or row["severity"]


def release_verdict(status: str, open_counts: dict, tools: List[dict]) -> str:
    """Shared release verdict, matching certificateOf() in ui/src/lib/results.ts."""
    if status == "failed":
        return "failed"
    if status == "running":
        return "running"
    counts = open_counts or {}
    tool_list = [t for t in (tools or []) if isinstance(t, dict)]
    blockers = int(counts.get("Critical", 0) or 0) + int(counts.get("High", 0) or 0)
    failed = any(t.get("status") in ("failed", "timeout") for t in tool_list)
    if blockers > 0 or failed:
        return "not_ready"
    if status == "cancelled" or any(t.get("status") == "missing" for t in tool_list) or not tool_list:
        return "incomplete"
    return "ready"


class ScanHistory:
    def __init__(self, db_path=None):
        self.path = Path(db_path) if db_path else DEFAULT_DB
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._conn()) as c:
            c.executescript(_SCHEMA)
            # additive migrations: databases made before projects/fingerprints lack these columns
            scan_cols = {r[1] for r in c.execute("PRAGMA table_info(scans)")}
            for name, ddl in (
                ("tools", "TEXT NOT NULL DEFAULT '[]'"),
                ("project_id", "INTEGER REFERENCES projects(id) ON DELETE SET NULL"),
                ("exclude_paths", "TEXT NOT NULL DEFAULT '[]'"),
                ("excluded_count", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if name not in scan_cols:
                    c.execute(f"ALTER TABLE scans ADD COLUMN {name} {ddl}")
            sup_cols = {r[1] for r in c.execute("PRAGMA table_info(suppressions)")}
            for name, ddl in (("fingerprint", "TEXT"), ("title", "TEXT"), ("severity", "TEXT")):
                if name not in sup_cols:
                    c.execute(f"ALTER TABLE suppressions ADD COLUMN {name} {ddl}")
            c.execute("CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, started)")
            c.execute("CREATE INDEX IF NOT EXISTS idx_suppressions_target ON suppressions(target_url, source_path)")
            c.commit()

    def _conn(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=10)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA foreign_keys = ON")
        c.execute("PRAGMA secure_delete = ON")     # a deleted scan's findings (secret evidence too) are overwritten, not left in free pages
        return c

    def _run(self, sql: str, args=(), many: bool = False, fetch: str = ""):
        """One short transaction; closes the connection (the `with conn` form alone leaks it)."""
        with closing(self._conn()) as c, c:
            cur = c.executemany(sql, args) if many else c.execute(sql, args)
            if fetch == "all":
                return cur.fetchall()
            if fetch == "one":
                return cur.fetchone()
            return cur.lastrowid

    # --- scans -------------------------------------------------------------

    def start_scan(self, target_url: str, source_path: str, profile: str, *,
                   project_id: Optional[int] = None) -> int:
        return self._run("INSERT INTO scans (started, target_url, source_path, profile, project_id) VALUES (?,?,?,?,?)",
                         (time.time(), target_url or "", source_path or "", profile, project_id))

    def finish_scan(self, scan_id: int, findings: List[dict], status: str = "complete", *,
                    tools: Optional[List[dict]] = None, exclude_paths: Optional[List[str]] = None,
                    excluded_count: int = 0) -> None:
        """Store the final findings (list of Finding.to_dict()), each tool's last status, and close the scan."""
        counts: dict = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            c.executemany("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?)",
                          [(scan_id, f["id"], f["severity"], f.get("title") or "", f.get("location"),
                            json.dumps(f)) for f in findings])
            c.execute("UPDATE scans SET finished=?, status=?, total=?, counts=?, tools=?, exclude_paths=?, excluded_count=? WHERE id=?",
                      (time.time(), status, len(findings), json.dumps(counts), json.dumps(tools or []),
                       json.dumps(exclude_paths or []), int(excluded_count), scan_id))

    def import_scan(self, label: str, findings: List[dict], tools: List[dict]) -> int:
        """Store findings read from a file as a finished scan (profile "imported", source "imported: <file name>")."""
        sid = self.start_scan("", f"imported: {label}", "imported")
        self.finish_scan(sid, findings, "complete", tools=tools)
        return sid

    def list_scans(self, limit: int = 50, target_url: Optional[str] = None,
                   project_id: Optional[int] = None) -> List[dict]:
        q, args, where = "SELECT * FROM scans", [], []
        if target_url is not None:
            where.append("target_url=?")
            args.append(target_url)
        if project_id is not None:
            where.append("project_id=?")
            args.append(project_id)
        if where:
            q += " WHERE " + " AND ".join(where)
        rows = self._run(q + " ORDER BY started DESC LIMIT ?", (*args, limit), fetch="all")
        return [_decode_scan(r) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[dict]:
        s = self._run("SELECT * FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s:
            return None
        rows = self._run("SELECT data FROM findings WHERE scan_id=?", (scan_id,), fetch="all")
        findings = [_json_load(r["data"], {}) for r in rows]
        findings = [f for f in findings if isinstance(f, dict)]
        # suppressions are applied when reading, never when writing: the stored findings stay as the tools reported
        # them, so undo is just deleting the row (shortcut: stored `counts`/`total` stay raw, they feed the History list)
        matches = self.match_suppressions(findings, s["target_url"], s["source_path"])
        for f in findings:
            sup = matches.get(f.get("id"))
            if sup:
                f["suppressed"] = sup
        return dict(_decode_scan(s), findings=findings,
                    suppressed=sum(1 for f in findings if "suppressed" in f))

    def previous_scan_id(self, scan_id: int) -> Optional[int]:
        """Latest earlier complete scan of the same project (fallback: same target + source); a failed or
        cancelled one is no fair baseline."""
        s = self._run("SELECT project_id FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s:
            return None
        if s["project_id"] is not None:
            r = self._run("""SELECT p.id FROM scans s JOIN scans p
                             ON p.project_id = s.project_id
                             AND p.started < s.started AND p.finished IS NOT NULL AND p.status = 'complete'
                             WHERE s.id=? ORDER BY p.started DESC LIMIT 1""", (scan_id,), fetch="one")
            if r:
                return r["id"]
        r = self._run("""SELECT p.id FROM scans s JOIN scans p
                         ON p.target_url=s.target_url AND p.source_path=s.source_path
                         AND p.started < s.started AND p.finished IS NOT NULL AND p.status = 'complete'
                         WHERE s.id=? ORDER BY p.started DESC LIMIT 1""", (scan_id,), fetch="one")
        return r["id"] if r else None

    def delete_scan(self, scan_id: int) -> None:
        self._run("DELETE FROM scans WHERE id=?", (scan_id,))

    def stats(self) -> dict:
        """Row counts and on-disk database size for the Settings -> Storage & Data panel."""
        row = self._run("SELECT COUNT(*) AS n, MIN(started) AS oldest FROM scans", fetch="one")
        try:
            db_bytes = self.path.stat().st_size if self.path.is_file() else 0
        except OSError:
            db_bytes = 0
        return {
            "scan_count": int(row["n"]) if row else 0,
            "oldest_scan": float(row["oldest"]) if row and row["oldest"] is not None else None,
            "db_bytes": db_bytes,
            "db_path": str(self.path),
            "data_dir": str(self.path.parent),
        }

    def prune_scans(self, older_than_days: int, *, exclude_scan_id: Optional[int] = None, dry_run: bool = False) -> int:
        """Delete scans started more than `older_than_days` ago (never `exclude_scan_id`). Returns count matched/deleted."""
        if older_than_days < 1:
            raise ValueError("older_than_days must be at least 1")
        cutoff = time.time() - older_than_days * 86400
        excluded = exclude_scan_id if exclude_scan_id is not None else -1
        with closing(self._conn()) as c:
            row = c.execute("SELECT COUNT(*) AS n FROM scans WHERE started < ? AND id != ?", (cutoff, excluded)).fetchone()
            count = int(row["n"]) if row else 0
            if dry_run or count == 0:
                return count
            with c:
                c.execute("DELETE FROM scans WHERE started < ? AND id != ?", (cutoff, excluded))
            try:
                c.execute("VACUUM")
            except sqlite3.OperationalError:
                pass
            return count

    # --- projects (saved scan presets) --------------------------------------

    def _validate_project_data(self, data: dict) -> dict:
        if not isinstance(data, dict):
            raise ValueError("project data must be an object")
        if any(str(k).lower() in _AUTH_KEYS for k in data):
            raise ValueError("projects must never store credentials (auth/authorized is not allowed)")
        return data

    def _project_fields(self, data: dict, existing: Optional[dict] = None) -> dict:
        out: dict = {}
        if "name" in data or existing is None:
            name = str(data.get("name") or "").strip()
            if not name:
                raise ValueError("project name is required")
            out["name"] = name
        if "profile" in data or existing is None:
            profile = data.get("profile") or "standard"
            if profile not in PROFILES:
                raise ValueError(f"unknown profile '{profile}'")
            out["profile"] = profile
        for key in _PROJECT_TEXT:
            if key in data:
                out[key] = str(data.get(key) or "").strip()
            elif existing is None:
                out[key] = ""
        if "shallow" in data:
            out["shallow"] = int(bool(data.get("shallow")))
        elif existing is None:
            out["shallow"] = 0
        if "licenses" in data:
            out["licenses"] = int(bool(data.get("licenses")))
        elif existing is None:
            out["licenses"] = 0
        if "scope" in data:
            scope = data.get("scope")
            if scope is None:
                scope = []
            if not isinstance(scope, (list, tuple)):
                raise ValueError("scope must be a list")
            out["scope"] = json.dumps(list(scope))
        elif existing is None:
            out["scope"] = "[]"
        if "tools" in data:
            tools = data.get("tools")
            if tools is None:
                tools = {}
            if not isinstance(tools, dict):
                raise ValueError("tools must be an object")
            out["tools"] = json.dumps(tools)
        elif existing is None:
            out["tools"] = "{}"
        return out

    def _get_project_row(self, project_id: int):
        return self._run(
            """SELECT p.*,
                      (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) AS scan_count,
                      (SELECT MAX(s.started) FROM scans s WHERE s.project_id = p.id) AS last_scan_at
               FROM projects p WHERE p.id=?""", (project_id,), fetch="one")

    def list_projects(self) -> List[dict]:
        rows = self._run(
            """SELECT p.*,
                      (SELECT COUNT(*) FROM scans s WHERE s.project_id = p.id) AS scan_count,
                      (SELECT MAX(s.started) FROM scans s WHERE s.project_id = p.id) AS last_scan_at
               FROM projects p ORDER BY p.updated DESC, p.name ASC""", fetch="all")
        return [_decode_project(r) for r in rows]

    def get_project(self, project_id: int) -> Optional[dict]:
        row = self._get_project_row(project_id)
        return _decode_project(row) if row else None

    def create_project(self, data: dict) -> dict:
        data = self._validate_project_data(data)
        fields = self._project_fields(data)
        now = time.time()
        fields["created"] = now
        fields["updated"] = now
        cols = list(fields)
        sql = f"INSERT INTO projects ({', '.join(cols)}) VALUES ({', '.join('?' for _ in cols)})"
        try:
            new_id = self._run(sql, tuple(fields[c] for c in cols))
        except sqlite3.IntegrityError as e:
            raise ValueError(f"a project named '{fields['name']}' already exists") from e
        return self.get_project(new_id)

    def update_project(self, project_id: int, data: dict) -> Optional[dict]:
        data = self._validate_project_data(data)
        existing = self.get_project(project_id)
        if not existing:
            return None
        fields = self._project_fields(data, existing)
        if not fields and "name" not in data and "profile" not in data:
            return existing
        fields["updated"] = time.time()
        cols = list(fields)
        sql = f"UPDATE projects SET {', '.join(c + '=?' for c in cols)} WHERE id=?"
        try:
            self._run(sql, (*(fields[c] for c in cols), project_id))
        except sqlite3.IntegrityError as e:
            raise ValueError(f"a project named '{fields.get('name', existing['name'])}' already exists") from e
        return self.get_project(project_id)

    def delete_project(self, project_id: int) -> bool:
        with closing(self._conn()) as c, c:
            cur = c.execute("DELETE FROM projects WHERE id=?", (project_id,))
            return cur.rowcount > 0

    # --- suppressions -------------------------------------------------------

    def _active_suppression_rows(self, target_url: str, source_path: str) -> List[dict]:
        rows = self._run("""SELECT target_url, source_path, finding_id, status, reason, created, expires,
                                   fingerprint, title, severity
                            FROM suppressions
                            WHERE target_url=? AND source_path=? AND (expires IS NULL OR expires > ?)
                            ORDER BY created DESC""",
                         (target_url, source_path, time.time()), fetch="all")
        return [dict(r) for r in rows]

    def _active_suppressions(self, target_url: str, source_path: str) -> dict:
        """finding_id -> {status, reason, created, expires} for this target + source; an expired row does not count."""
        return {r["finding_id"]: _suppression_view(r)
                for r in self._active_suppression_rows(target_url, source_path)}

    def match_suppressions(self, findings: List[dict], target_url: str, source_path: str) -> dict:
        """Map finding['id'] -> suppression for findings hidden by an active suppression.

        Exact finding_id always matches first. Code/secret findings whose line moved match by
        fingerprint, but only when that fingerprint is unique among the scan's findings: two
        identical findings in one file must not both hide behind a single suppression."""
        rows = self._active_suppression_rows(target_url, source_path)
        if not rows or not findings:
            return {}
        by_id = {r["finding_id"]: r for r in rows}
        matched: dict = {}
        for f in findings:
            fid = f.get("id")
            if fid in by_id:
                matched[fid] = _suppression_view(by_id[fid])
        fp_rows: dict = {}
        for r in rows:
            fp = r.get("fingerprint")
            if fp:
                fp_rows.setdefault(fp, []).append(r)
        if fp_rows:
            fps = [finding_fingerprint(f) for f in findings]
            fp_counts: dict = {}
            for fp in fps:
                if fp:
                    fp_counts[fp] = fp_counts.get(fp, 0) + 1
            for f, fp in zip(findings, fps):
                fid = f.get("id")
                if not fp or fid in matched or fp_counts[fp] != 1:
                    continue
                fp_list = fp_rows.get(fp)
                if fp_list:
                    matched[fid] = _suppression_view(fp_list[0])
        return matched

    def suppress(self, scan_id: int, finding_id: str, status: str, reason: str, days: Optional[int] = None) -> bool:
        """Hide a finding of this scan's target + source from now on. False when the scan or finding is unknown."""
        if status not in SUPPRESS_STATUSES:
            raise ValueError("unknown suppression status")
        s = self._run("SELECT target_url, source_path FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s:
            return False
        row = self._run("SELECT severity, title, data FROM findings WHERE scan_id=? AND finding_id=?",
                        (scan_id, finding_id), fetch="one")
        if not row:
            return False
        fp, title, severity = _finding_meta(row)
        now = time.time()
        self._run("""INSERT OR REPLACE INTO suppressions
                     (target_url, source_path, finding_id, status, reason, created, expires, fingerprint, title, severity)
                     VALUES (?,?,?,?,?,?,?,?,?,?)""",
                  (s["target_url"], s["source_path"], finding_id, status, reason, now,
                   now + days * 86400 if days else None, fp, title, severity))
        return True

    def suppress_bulk(self, scan_id: int, finding_ids: List[str], status: str, reason: str,
                      days: Optional[int] = None) -> int:
        """Suppress many findings of one scan atomically; returns how many existing findings were suppressed."""
        if status not in SUPPRESS_STATUSES:
            raise ValueError("unknown suppression status")
        if not isinstance(finding_ids, (list, tuple)):
            raise ValueError("finding_ids must be a list")
        if not finding_ids:
            raise ValueError("finding_ids must not be empty")
        if len(finding_ids) > 500:
            raise ValueError("too many finding_ids (max 500)")
        ids = list(dict.fromkeys(finding_ids))
        placeholders = ",".join("?" for _ in ids)
        now = time.time()
        expires = now + days * 86400 if days else None
        with closing(self._conn()) as c, c:
            s = c.execute("SELECT target_url, source_path FROM scans WHERE id=?", (scan_id,)).fetchone()
            if not s:
                return 0
            rows = c.execute(
                f"SELECT finding_id, severity, title, data FROM findings WHERE scan_id=? AND finding_id IN ({placeholders})",
                (scan_id, *ids)).fetchall()
            for row in rows:
                fp, title, severity = _finding_meta(row)
                c.execute("""INSERT OR REPLACE INTO suppressions
                             (target_url, source_path, finding_id, status, reason, created, expires, fingerprint, title, severity)
                             VALUES (?,?,?,?,?,?,?,?,?,?)""",
                          (s["target_url"], s["source_path"], row["finding_id"], status, reason, now, expires,
                           fp, title, severity))
            return len(rows)

    def unsuppress(self, scan_id: int, finding_id: str) -> bool:
        """Remove the suppression (also an expired or line-drifted fingerprint match). False when scan/finding unknown."""
        s = self._run("SELECT target_url, source_path FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s:
            return False
        row = self._run("SELECT severity, title, data FROM findings WHERE scan_id=? AND finding_id=?",
                        (scan_id, finding_id), fetch="one")
        if not row:
            return False
        fp, _, _ = _finding_meta(row)
        with closing(self._conn()) as c, c:
            cur = c.execute("DELETE FROM suppressions WHERE target_url=? AND source_path=? AND finding_id=?",
                            (s["target_url"], s["source_path"], finding_id))
            if cur.rowcount == 0 and fp:
                c.execute("DELETE FROM suppressions WHERE target_url=? AND source_path=? AND fingerprint=?",
                          (s["target_url"], s["source_path"], fp))
        return True

    def list_suppressions(self, *, status: Optional[str] = None, target: Optional[str] = None,
                          expiring_within_days: Optional[int] = None,
                          include_expired: bool = True) -> List[dict]:
        """All suppression rows with expiry info, optionally filtered for the suppression manager."""
        if status is not None and status not in SUPPRESS_STATUSES:
            raise ValueError("unknown suppression status")
        rows = self._run("""SELECT target_url, source_path, finding_id, status, reason, created, expires,
                                   fingerprint, title, severity
                            FROM suppressions ORDER BY created DESC""", fetch="all")
        now = time.time()
        out: List[dict] = []
        target_l = target.lower() if target else None
        cutoff = now + expiring_within_days * 86400 if expiring_within_days is not None else None
        for r in rows:
            d = dict(r)
            expires = d.get("expires")
            expired = expires is not None and expires <= now
            if expires is None:
                days_remaining = None
            elif expired:
                days_remaining = 0
            else:
                days_remaining = max(0, math.ceil((expires - now) / 86400))
            if d["target_url"] and d["source_path"]:
                label = f"{d['target_url']} ({d['source_path']})"
            else:
                label = d["target_url"] or d["source_path"] or ""
            d["expired"] = expired
            d["days_remaining"] = days_remaining
            d["label"] = label
            if status is not None and d["status"] != status:
                continue
            if target_l is not None and target_l not in d["target_url"].lower() and target_l not in d["source_path"].lower():
                continue
            if not include_expired and expired:
                continue
            if cutoff is not None and (expires is None or expired or expires > cutoff):
                continue
            out.append(d)
        return out

    def revoke_suppressions(self, items: List[dict]) -> int:
        """Delete suppressions by (target_url, source_path, finding_id) in one atomic transaction."""
        if not isinstance(items, (list, tuple)):
            raise ValueError("items must be a list")
        if len(items) > 500:
            raise ValueError("too many items (max 500)")
        if not items:
            return 0
        keys = []
        for item in items:
            if not isinstance(item, dict) or not all(k in item for k in ("target_url", "source_path", "finding_id")):
                raise ValueError("each item needs target_url, source_path and finding_id")
            keys.append((item["target_url"], item["source_path"], item["finding_id"]))
        deleted = 0
        with closing(self._conn()) as c, c:
            for target_url, source_path, finding_id in keys:
                cur = c.execute("DELETE FROM suppressions WHERE target_url=? AND source_path=? AND finding_id=?",
                                (target_url, source_path, finding_id))
                deleted += cur.rowcount
        return deleted

    # --- trends -------------------------------------------------------------

    def get_trends(self, *, project_id: Optional[int] = None, target_url: str = "",
                   source_path: str = "", limit: int = 30) -> List[dict]:
        """Suppression-aware post-suppression severity counts + release verdict per complete scan."""
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 30
        limit = max(1, min(limit, 100))
        if project_id is not None:
            rows = self._run("SELECT * FROM scans WHERE status='complete' AND project_id=? "
                             "ORDER BY started DESC, id DESC LIMIT ?", (project_id, limit), fetch="all")
        else:
            rows = self._run("SELECT * FROM scans WHERE status='complete' AND target_url=? AND source_path=? "
                             "ORDER BY started DESC, id DESC LIMIT ?",
                             (target_url or "", source_path or "", limit), fetch="all")
        out: List[dict] = []
        for s in reversed(rows):
            scan = _decode_scan(s)
            frows = self._run("SELECT data FROM findings WHERE scan_id=?", (scan["id"],), fetch="all")
            findings = [_json_load(r["data"], {}) for r in frows]
            findings = [f for f in findings if isinstance(f, dict)]
            matches = self.match_suppressions(findings, scan["target_url"], scan["source_path"])
            counts = {sev: 0 for sev in SEVERITIES}
            suppressed_count = 0
            for f in findings:
                if f.get("id") in matches:
                    suppressed_count += 1
                elif f.get("severity") in counts:
                    counts[f["severity"]] += 1
            tools = scan["tools"]
            broken = [str(t.get("tool") or "") for t in tools
                      if isinstance(t, dict) and t.get("status") in ("missing", "failed", "timeout")]
            out.append({
                "id": scan["id"],
                "started": scan["started"],
                "finished": scan["finished"],
                "profile": scan["profile"],
                "target_url": scan["target_url"],
                "source_path": scan["source_path"],
                "project_id": scan["project_id"],
                "counts": counts,
                "total_open": sum(counts.values()),
                "suppressed_count": suppressed_count,
                "verdict": release_verdict(scan["status"], counts, tools),
                "tools_broken": broken,
            })
        return out

    # --- diff ---------------------------------------------------------------

    def diff(self, old_id: int, new_id: int) -> dict:
        """new_findings = only in new, fixed = only in old, unchanged = in both (severity moves listed).
        Suppressed findings (same target + source, so the same rows apply to both scans) are left out of every list
        and counted in `suppressed`: a finding the user accepted must not come back as "new"."""
        old, new = self.get_scan(old_id), self.get_scan(new_id)
        if not old or not new:
            raise KeyError("unknown scan id")
        o = {f["id"]: f for f in old["findings"] if "suppressed" not in f}
        n = {f["id"]: f for f in new["findings"] if "suppressed" not in f}
        return {
            "old": old_id, "new": new_id, "suppressed": new["suppressed"],
            "new_findings": [n[i] for i in n if i not in o],
            "fixed": [o[i] for i in o if i not in n],
            "unchanged": [n[i] for i in n if i in o],
            "severity_changed": [{"id": i, "from": o[i]["severity"], "to": n[i]["severity"], "title": n[i]["title"]}
                                 for i in n if i in o and o[i]["severity"] != n[i]["severity"]],
        }
