"""Suppression-aware trends and shared release verdict (§4.3)."""
import os
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.history import ScanHistory, release_verdict
from scanners.normalize import FindingNormalizer

OK_TOOLS = [{"tool": "semgrep", "status": "ok", "findings": 0, "detail": "", "phase": "sast"},
            {"tool": "trivy", "status": "ok", "findings": 0, "detail": "", "phase": "dependency"}]
ZERO = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}


def F(fid, sev, title=None, loc="x"):
    return {"id": fid, "severity": sev, "title": title or f"title-{fid}", "location": loc}


def code_finding(location, title="Command injection", evidence="os.system(input())", rule_id="configs.command-injection"):
    stored, _ = FindingNormalizer().add(Finding(
        id="", severity=Severity.HIGH, title=title, evidence=evidence, location=location,
        rule_id=rule_id, cwe_ids=["CWE-78"], tool_source=["sast"]))
    return stored.to_dict()


def add_scan(h, target, source="", findings=None, tools=None, status="complete", profile="standard", project_id=None):
    sid = h.start_scan(target, source, profile, project_id=project_id)
    h.finish_scan(sid, findings or [], status, tools=OK_TOOLS if tools is None else tools)
    return sid


def test_release_verdict_matches_certificate():
    assert release_verdict("failed", ZERO, OK_TOOLS) == "failed"
    assert release_verdict("running", ZERO, OK_TOOLS) == "running"
    assert release_verdict("complete", {**ZERO, "Critical": 1}, OK_TOOLS) == "not_ready"
    assert release_verdict("complete", {**ZERO, "High": 1}, OK_TOOLS) == "not_ready"
    assert release_verdict("complete", {**ZERO, "Medium": 5, "Low": 2, "Info": 1}, OK_TOOLS) == "ready"
    assert release_verdict("complete", ZERO, [{"tool": "nmap", "status": "failed"}]) == "not_ready"
    assert release_verdict("complete", ZERO, [{"tool": "zap", "status": "timeout"}]) == "not_ready"
    assert release_verdict("complete", ZERO, [{"tool": "zap", "status": "missing"}]) == "incomplete"
    assert release_verdict("cancelled", ZERO, OK_TOOLS) == "incomplete"
    assert release_verdict("complete", ZERO, []) == "incomplete"
    assert release_verdict("complete", ZERO, [{"tool": "a", "status": "ok"}, {"tool": "b", "status": "skipped"}]) == "ready"
    # blockers and failed tools beat cancelled/missing; cancelled with High still not_ready
    assert release_verdict("cancelled", {**ZERO, "High": 1}, [{"tool": "x", "status": "missing"}]) == "not_ready"
    assert release_verdict("complete", ZERO, [{"tool": "x", "status": "failed"}, {"tool": "y", "status": "missing"}]) == "not_ready"


def test_suppression_flips_open_counts_and_verdict():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target, source = "http://trend.test", "/src"
        high = code_finding("app.py:15")
        low = F("SA-LOW", "Low")
        sid = add_scan(h, target, source, [high, low], OK_TOOLS)
        trend = h.get_trends(target_url=target, source_path=source)
        assert len(trend) == 1
        t = trend[0]
        assert t["id"] == sid and t["profile"] == "standard" and t["project_id"] is None
        assert t["counts"] == {"Critical": 0, "High": 1, "Medium": 0, "Low": 1, "Info": 0}
        assert t["total_open"] == 2 and t["suppressed_count"] == 0 and t["verdict"] == "not_ready"
        assert t["tools_broken"] == [] and t["finished"] is not None and t["started"] > 0
        assert t["target_url"] == target and t["source_path"] == source

        assert h.suppress(sid, high["id"], "accepted", "release exception") is True
        t2 = h.get_trends(target_url=target, source_path=source)[0]
        assert t2["counts"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 1, "Info": 0}
        assert t2["total_open"] == 1 and t2["suppressed_count"] == 1
        assert t2["verdict"] == "ready", "suppressing the only High flips NOT READY -> READY when tools are ok"

        assert h.unsuppress(sid, high["id"]) is True
        assert h.get_trends(target_url=target, source_path=source)[0]["verdict"] == "not_ready"


def test_tool_failures_missing_and_excluded_statuses():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target = "http://tools.test"
        failed_tool = add_scan(h, target, findings=[], tools=[{"tool": "nmap", "status": "failed"}])
        time.sleep(0.01)
        timeout_tool = add_scan(h, target, findings=[], tools=[{"tool": "zap", "status": "timeout"}])
        time.sleep(0.01)
        missing_tool = add_scan(h, target, findings=[], tools=[{"tool": "zap", "status": "missing"}])
        time.sleep(0.01)
        no_tools = add_scan(h, target, findings=[], tools=[])
        time.sleep(0.01)
        skipped_tool = add_scan(h, target, findings=[], tools=[{"tool": "zap", "status": "skipped"}])
        time.sleep(0.01)
        medium_only = add_scan(h, target, findings=[F("M", "Medium")], tools=OK_TOOLS)
        time.sleep(0.01)
        failed_scan = add_scan(h, target, findings=[F("H", "High")], tools=OK_TOOLS, status="failed")
        time.sleep(0.01)
        cancelled_scan = add_scan(h, target, findings=[], tools=OK_TOOLS, status="cancelled")

        trend = h.get_trends(target_url=target, source_path="")
        ids = [t["id"] for t in trend]
        assert failed_scan not in ids and cancelled_scan not in ids, "only complete scans appear in trends"
        assert ids == [failed_tool, timeout_tool, missing_tool, no_tools, skipped_tool, medium_only]
        by_id = {t["id"]: t for t in trend}
        assert by_id[failed_tool]["verdict"] == "not_ready" and by_id[failed_tool]["total_open"] == 0
        assert by_id[failed_tool]["tools_broken"] == ["nmap"]
        assert by_id[timeout_tool]["verdict"] == "not_ready" and by_id[timeout_tool]["tools_broken"] == ["zap"]
        assert by_id[missing_tool]["verdict"] == "incomplete" and by_id[missing_tool]["tools_broken"] == ["zap"]
        assert by_id[no_tools]["verdict"] == "incomplete" and by_id[no_tools]["tools_broken"] == []
        assert by_id[skipped_tool]["verdict"] == "ready", "skipped is a choice, not a broken tool"
        assert by_id[medium_only]["verdict"] == "ready" and by_id[medium_only]["total_open"] == 1


def test_project_trends_across_port_change():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        p1 = h.create_project({"name": "API 1", "target_url": "http://127.0.0.1:8000"})
        p2 = h.create_project({"name": "API 2", "target_url": "http://127.0.0.1:8002"})
        s1 = add_scan(h, "http://127.0.0.1:8000", "", [F("H1", "High")], OK_TOOLS, project_id=p1["id"])
        time.sleep(0.01)
        s2 = add_scan(h, "http://127.0.0.1:8001", "", [F("H1", "High"), F("M1", "Medium")], OK_TOOLS, project_id=p1["id"])
        s3 = add_scan(h, "http://127.0.0.1:8002", "", [F("H2", "High")], OK_TOOLS, project_id=p2["id"])
        time.sleep(0.01)
        unscoped = add_scan(h, "http://127.0.0.1:8000", "", [F("H1", "High")], OK_TOOLS)

        p1_trend = h.get_trends(project_id=p1["id"])
        assert [t["id"] for t in p1_trend] == [s1, s2], "same project continues across a target port change"
        assert [t["target_url"] for t in p1_trend] == ["http://127.0.0.1:8000", "http://127.0.0.1:8001"]
        assert all(t["project_id"] == p1["id"] for t in p1_trend)
        assert p1_trend[0]["total_open"] == 1 and p1_trend[0]["verdict"] == "not_ready"
        assert p1_trend[1]["total_open"] == 2 and p1_trend[1]["counts"]["High"] == 1 and p1_trend[1]["verdict"] == "not_ready"
        # suppressing by fingerprint on the target only applies to matching target/source scans
        assert [t["id"] for t in h.get_trends(project_id=p2["id"])] == [s3]
        # unscoped trends match target_url + source_path only, chronological
        unscoped_trend = h.get_trends(target_url="http://127.0.0.1:8000", source_path="")
        assert [t["id"] for t in unscoped_trend] == [s1, unscoped]
        assert h.get_trends(target_url="http://nope", source_path="") == []


def test_limit_clamping_and_chronological_order():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target = "http://limit.test"
        sids = []
        for i in range(5):
            sids.append(add_scan(h, target, "", [F(f"F{i}", "Low")], OK_TOOLS))
            time.sleep(0.01)
        assert [t["id"] for t in h.get_trends(target_url=target, source_path="", limit=2)] == sids[-2:]
        assert [t["id"] for t in h.get_trends(target_url=target, source_path="", limit=1)] == [sids[-1]]
        assert [t["id"] for t in h.get_trends(target_url=target, source_path="", limit=0)] == [sids[-1]], "limit 0 clamps to 1"
        assert [t["id"] for t in h.get_trends(target_url=target, source_path="", limit=-7)] == [sids[-1]]
        assert [t["id"] for t in h.get_trends(target_url=target, source_path="", limit=500)] == sids
        starts = [t["started"] for t in h.get_trends(target_url=target, source_path="", limit=50)]
        assert starts == sorted(starts)

    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target = "http://many.test"
        many = [add_scan(h, target, "") for _ in range(101)]
        capped = h.get_trends(target_url=target, source_path="", limit=500)
        assert len(capped) == 100, "limit clamps to 100"
        assert [t["id"] for t in capped] == many[1:], "latest 100 scans, chronological"


if __name__ == "__main__":
    test_release_verdict_matches_certificate()
    test_suppression_flips_open_counts_and_verdict()
    test_tool_failures_missing_and_excluded_statuses()
    test_project_trends_across_port_change()
    test_limit_clamping_and_chronological_order()
    print("ok")
