"""Tests for scanners/history.py and its orchestrator wiring (source-only scans, no network)."""
import asyncio
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.history import ScanHistory
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.scan_config import ScanConfig

F = lambda i, sev="High": {"id": i, "severity": sev, "title": "t" + i, "location": "x"}


def test_store_and_diff():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        a = h.start_scan("http://x", "", "quick")
        h.finish_scan(a, [F("1"), F("2", "Low"), F("3")])
        b = h.start_scan("http://x", "", "quick")
        h.finish_scan(b, [F("2", "High"), F("3"), F("4")])
        other = h.start_scan("http://y", "", "quick")
        h.finish_scan(other, [F("9")])
        assert h.previous_scan_id(b) == a and h.previous_scan_id(a) is None
        df = h.diff(a, b)
        assert [f["id"] for f in df["new_findings"]] == ["4"]
        assert [f["id"] for f in df["fixed"]] == ["1"]
        assert sorted(f["id"] for f in df["unchanged"]) == ["2", "3"]
        assert df["severity_changed"][0]["id"] == "2" and df["severity_changed"][0]["to"] == "High"
        assert h.get_scan(a)["counts"] == {"High": 2, "Low": 1}
        assert [s["id"] for s in h.list_scans(target_url="http://x")] == [b, a]
        h.delete_scan(a)
        assert h.get_scan(a) is None and h.get_scan(b)["total"] == 3  # cascade only removes scan a's rows


def test_deleted_scan_leaves_no_evidence_in_the_file():
    # findings can quote a leaked secret: deleting the scan must overwrite it, not leave it in SQLite's free pages
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        h = ScanHistory(db)
        keep, gone = h.start_scan("http://x", "", "quick"), h.start_scan("http://x", "", "quick")
        h.finish_scan(keep, [F("1")])
        h.finish_scan(gone, [{**F("2"), "evidence": "AKIA" + "Z7SECRETLEAKCANARY" * 40}])
        assert b"Z7SECRETLEAKCANARY" in db.read_bytes()
        h.delete_scan(gone)
        assert b"Z7SECRETLEAKCANARY" not in db.read_bytes() and h.get_scan(keep)["total"] == 1


def _scan(src, db, out):
    o = SecurityAgentOrchestrator(config=ScanConfig(source_path=str(src), profile="quick",
                                                    phases={"dependency": False}),
                                  output_dir=out, history_db=db)
    asyncio.run(o.run_full_scan())
    return o


def test_orchestrator_records_and_diffs():
    from tools.binpath import which
    if not (which("semgrep") or which("bandit")):   # a real scan: without a code scanner there is nothing to find or fix
        print("skipped test_orchestrator_records_and_diffs: needs semgrep or bandit installed")  # scripts cannot pytest.skip
        return
    with tempfile.TemporaryDirectory() as d:
        src, db, out = Path(d) / "proj", Path(d) / "h.db", Path(d) / "out"
        src.mkdir()
        (src / "app.py").write_text("import os\nos.system(input())\n")
        o1 = _scan(src, db, out)
        (src / "app.py").write_text("print('fixed')\n")
        o2 = _scan(src, db, out)
        h = ScanHistory(db)
        assert h.previous_scan_id(o2.scan_id) == o1.scan_id
        df = h.diff(o1.scan_id, o2.scan_id)
        assert df["fixed"] and not df["new_findings"], df
        assert h.get_scan(o1.scan_id)["status"] == "complete"


if __name__ == "__main__":
    test_store_and_diff()
    test_deleted_scan_leaves_no_evidence_in_the_file()
    test_orchestrator_records_and_diffs()
    print("all ok")
