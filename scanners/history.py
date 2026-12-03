"""
Scan history (SQLite) and scan-to-scan diff
===========================================

One row per scan in `scans`, one row per normalized finding in `findings`.
Finding IDs are stable (see normalize.py), so diff(old, new) can report what is
new, fixed or unchanged between two scans of the same target.
"""

import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from typing import List, Optional

DEFAULT_DB = Path.home() / ".scanseal" / "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started REAL NOT NULL, finished REAL,
    target_url TEXT NOT NULL DEFAULT '', source_path TEXT NOT NULL DEFAULT '',
    profile TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running',
    total INTEGER NOT NULL DEFAULT 0, counts TEXT NOT NULL DEFAULT '{}'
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
    PRIMARY KEY (target_url, source_path, finding_id)
);
"""

SUPPRESS_STATUSES = ("false_positive", "accepted")


class ScanHistory:
    def __init__(self, db_path=None):
        self.path = Path(db_path) if db_path else DEFAULT_DB
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._conn()) as c:
            c.executescript(_SCHEMA)
            # databases made before tool status was stored lack the column; their scans read as []
            if "tools" not in {r[1] for r in c.execute("PRAGMA table_info(scans)")}:
                c.execute("ALTER TABLE scans ADD COLUMN tools TEXT NOT NULL DEFAULT '[]'")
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

    def start_scan(self, target_url: str, source_path: str, profile: str) -> int:
        return self._run("INSERT INTO scans (started, target_url, source_path, profile) VALUES (?,?,?,?)",
                         (time.time(), target_url or "", source_path or "", profile))

    def finish_scan(self, scan_id: int, findings: List[dict], status: str = "complete", *,
                    tools: Optional[List[dict]] = None) -> None:
        """Store the final findings (list of Finding.to_dict()) and each tool's last status, and close the scan."""
        counts: dict = {}
        for f in findings:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        with closing(self._conn()) as c, c:
            c.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            c.executemany("INSERT OR REPLACE INTO findings VALUES (?,?,?,?,?,?)",
                          [(scan_id, f["id"], f["severity"], f.get("title") or "", f.get("location"),
                            json.dumps(f)) for f in findings])
            c.execute("UPDATE scans SET finished=?, status=?, total=?, counts=?, tools=? WHERE id=?",
                      (time.time(), status, len(findings), json.dumps(counts), json.dumps(tools or []), scan_id))

    def import_scan(self, label: str, findings: List[dict], tools: List[dict]) -> int:
        """Store findings read from a file as a finished scan (profile "imported", source "imported: <file name>")."""
        sid = self.start_scan("", f"imported: {label}", "imported")
        self.finish_scan(sid, findings, "complete", tools=tools)
        return sid

    def list_scans(self, limit: int = 50, target_url: Optional[str] = None) -> List[dict]:
        q, args = "SELECT * FROM scans", []
        if target_url is not None:
            q += " WHERE target_url=?"
            args.append(target_url)
        rows = self._run(q + " ORDER BY started DESC LIMIT ?", (*args, limit), fetch="all")
        return [dict(r, counts=json.loads(r["counts"]), tools=json.loads(r["tools"])) for r in rows]

    def get_scan(self, scan_id: int) -> Optional[dict]:
        s = self._run("SELECT * FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s:
            return None
        rows = self._run("SELECT data FROM findings WHERE scan_id=?", (scan_id,), fetch="all")
        findings = [json.loads(r["data"]) for r in rows]
        # suppressions are applied when reading, never when writing: the stored findings stay as the tools reported
        # them, so undo is just deleting the row (shortcut: stored `counts`/`total` stay raw, they feed the History list)
        active = self._active_suppressions(s["target_url"], s["source_path"])
        for f in findings:
            if f["id"] in active:
                f["suppressed"] = active[f["id"]]
        return dict(s, counts=json.loads(s["counts"]), tools=json.loads(s["tools"]), findings=findings,
                    suppressed=sum(1 for f in findings if "suppressed" in f))

    def _active_suppressions(self, target_url: str, source_path: str) -> dict:
        """finding_id -> {status, reason, created, expires} for this target + source; an expired row does not count."""
        rows = self._run("""SELECT finding_id, status, reason, created, expires FROM suppressions
                            WHERE target_url=? AND source_path=? AND (expires IS NULL OR expires > ?)""",
                         (target_url, source_path, time.time()), fetch="all")
        return {r["finding_id"]: {"status": r["status"], "reason": r["reason"], "created": r["created"],
                                  "expires": r["expires"]} for r in rows}

    def suppress(self, scan_id: int, finding_id: str, status: str, reason: str, days: Optional[int] = None) -> bool:
        """Hide a finding of this scan's target + source from now on. False when the scan or finding is unknown.
        shortcut: a code finding's id includes its line number, so the suppression stops matching when the line moves."""
        if status not in SUPPRESS_STATUSES:
            raise ValueError("unknown suppression status")
        s = self._run("SELECT target_url, source_path FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s or not self._run("SELECT 1 FROM findings WHERE scan_id=? AND finding_id=?", (scan_id, finding_id), fetch="one"):
            return False
        now = time.time()
        self._run("INSERT OR REPLACE INTO suppressions VALUES (?,?,?,?,?,?,?)",
                  (s["target_url"], s["source_path"], finding_id, status, reason, now,
                   now + days * 86400 if days else None))
        return True

    def unsuppress(self, scan_id: int, finding_id: str) -> bool:
        """Remove the suppression (also an expired one). False when the scan or finding is unknown."""
        s = self._run("SELECT target_url, source_path FROM scans WHERE id=?", (scan_id,), fetch="one")
        if not s or not self._run("SELECT 1 FROM findings WHERE scan_id=? AND finding_id=?", (scan_id, finding_id), fetch="one"):
            return False
        self._run("DELETE FROM suppressions WHERE target_url=? AND source_path=? AND finding_id=?",
                  (s["target_url"], s["source_path"], finding_id))
        return True

    def previous_scan_id(self, scan_id: int) -> Optional[int]:
        """Latest earlier complete scan of the same target + source (a failed or cancelled one is no fair baseline)."""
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
