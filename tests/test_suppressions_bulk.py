"""Fingerprints, line-drift suppressions, bulk suppress, suppression manager and fingerprints (§4.2)."""
import copy
import hashlib
import os
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Finding, Severity
from scanners.history import ScanHistory
from scanners.normalize import FindingNormalizer, compute_fingerprint, finding_fingerprint


def raises_value_error(fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def code_finding(location, title="Command injection", evidence="os.system(input())",
                 rule_id="configs.command-injection", severity=Severity.HIGH, cwe=None):
    return Finding(id="", severity=severity, title=title, evidence=evidence, location=location,
                   rule_id=rule_id, cwe_ids=cwe if cwe is not None else ["CWE-78"], tool_source=["sast"])


def normalized(f: Finding) -> Finding:
    stored, is_new = FindingNormalizer().add(copy.deepcopy(f))
    assert is_new
    return stored


def test_compute_fingerprint_and_dict_helper():
    f = Finding(id="", severity=Severity.HIGH, title="ignored when evidence exists",
                evidence="\n\n  first   line \t here \nsecond line", rule_id="R-1", cwe_ids=["CWE-79"])
    fp = compute_fingerprint(f, "code", "app.py")
    expected = "FP-" + hashlib.sha1(
        repr(("code", "app.py", "r-1", "first line here")).encode(), usedforsecurity=False
    ).hexdigest()[:12].upper()
    assert fp == expected and fp.startswith("FP-") and len(fp) == 15
    # line number and later evidence lines never change the fingerprint
    g = copy.deepcopy(f)
    g.location, g.line_number, g.evidence = "app.py:99", 99, "\n\n  first   line \t here \nthird line"
    assert compute_fingerprint(g, "code", "app.py") == fp
    # truncation at 200 chars
    long_a = copy.deepcopy(f)
    long_a.evidence = "x" * 200 + "A"
    long_b = copy.deepcopy(g)
    long_b.evidence = "x" * 200 + "B"
    assert compute_fingerprint(long_a, "code", "app.py") == compute_fingerprint(long_b, "code", "app.py")
    # title fallback is lowercased and whitespace-collapsed when there is no evidence
    no_ev = Finding(id="", severity=Severity.MEDIUM, title="  Some   Title ", evidence=None,
                    rule_id=None, cwe_ids=["CWE-79"])
    expected_title = "FP-" + hashlib.sha1(
        repr(("code", "app.py", "cwe-79", "some title")).encode(), usedforsecurity=False
    ).hexdigest()[:12].upper()
    assert compute_fingerprint(no_ev, "code", "app.py") == expected_title
    # secret uses kind in the hash; non-code kinds and empty paths are None
    assert compute_fingerprint(no_ev, "secret", "app.py") != expected_title
    assert compute_fingerprint(no_ev, "secret", "") is None
    for kind in ("web", "dep", "port", "header", "mock", "license", "guarddog"):
        assert compute_fingerprint(f, kind, "app.py") is None

    # stored finding carries the fingerprint in to_dict() and finding_fingerprint() reads/computes it
    raw = code_finding("app.py:15")
    stored = normalized(raw)
    assert stored.fingerprint == compute_fingerprint(raw, "code", "app.py")
    d = stored.to_dict()
    assert d["fingerprint"] == stored.fingerprint
    d_no_fp = dict(d)
    d_no_fp.pop("fingerprint")
    assert finding_fingerprint(d_no_fp) == stored.fingerprint
    assert finding_fingerprint(d) == stored.fingerprint
    # non-code dicts produce no fingerprint
    assert finding_fingerprint({"id": "W", "location": "http://x/", "title": "xss", "cwe_ids": ["CWE-79"]}) is None
    assert finding_fingerprint({"id": "PIP-1", "location": "requirements.txt -> flask==1", "cve_ids": ["CVE-1"]}) is None
    assert finding_fingerprint({"id": "NMAP-h-80", "location": "h:80", "title": "Open port 80/tcp (http)"}) is None
    assert finding_fingerprint({"id": "M", "location": "a.py:1", "tool_source": ["ZAP_MOCK"]}) is None
    assert finding_fingerprint({"id": "L", "location": "a.py:1", "rule_id": "trivy.license.mit"}) is None
    assert finding_fingerprint({"id": "G", "location": "a.py:1", "rule_id": "guarddog.pypi.x"}) is None
    # secret findings use the secret kind and match from dict fields
    sec = Finding(id="", severity=Severity.HIGH, title="Hardcoded secret", evidence="AKIA1234567890",
                  location="config.py:3", rule_id="secret.aws_key", cwe_ids=["CWE-798"], tool_source=["sast"])
    sec_stored = normalized(sec)
    assert sec_stored.fingerprint and sec_stored.fingerprint.startswith("FP-")
    assert compute_fingerprint(sec, "secret", "config.py") == sec_stored.fingerprint
    sec_d = sec_stored.to_dict()
    sec_d.pop("fingerprint")
    assert finding_fingerprint(sec_d) == sec_stored.fingerprint


def test_normalizer_exclude_fn():
    root = r"C:\work\proj"
    seen = []
    norm = FindingNormalizer(root, exclude_fn=lambda p: seen.append(p) or ("vendor" in p.replace("\\", "/") and p.endswith(".py")))
    vendor = Finding(id="", severity=Severity.HIGH, title="Vendor issue", evidence="x", location=root + r"\vendor\lib.py:10",
                     rule_id="r", cwe_ids=["CWE-79"], tool_source=["sast"], file_path=root + r"\vendor\lib.py")
    kept = Finding(id="", severity=Severity.HIGH, title="Real issue", evidence="os.system(input())", location=root + r"\app.py:5",
                   rule_id="configs.command-injection", cwe_ids=["CWE-78"], tool_source=["sast"])
    f, is_new = norm.add(vendor)
    assert is_new is False and norm.excluded_count == 1 and norm.findings == []
    f2, is_new2 = norm.add(kept)
    assert is_new2 is True and norm.excluded_count == 1 and [x.title for x in norm.findings] == ["Real issue"]
    assert f2.fingerprint and f2.fingerprint.startswith("FP-")
    assert seen and all(isinstance(p, str) for p in seen)

    # web and port findings have no file path and are never tested against exclude_fn;
    # dependency findings with a manifest path ("<manifest> -> <pkg>") ARE checked so exclude_paths covers lockfiles too
    n2 = FindingNormalizer(exclude_fn=lambda p: True)
    web = Finding(id="", severity=Severity.HIGH, title="Reflected XSS", location="http://127.0.0.1:8766/search?q=1",
                  cwe_ids=["CWE-79"], tool_source=["OWASP_ZAP"])
    dep = Finding(id="PIP-1", severity=Severity.HIGH, title="Vulnerable dependency: flask (CVE-1)",
                  location="tests/fixtures/requirements.txt -> flask==1", cve_ids=["CVE-1"], tool_source=["pip-audit"])
    port = Finding(id="NMAP-h-80", severity=Severity.INFO, title="Open port 80/tcp (http)", location="h:80",
                   tool_source=["nmap"])
    code = code_finding("src/app.py:1")
    for item in (web, dep, port, code):
        n2.add(copy.deepcopy(item))
    assert n2.excluded_count == 2
    assert sorted(f.title for f in n2.findings) == sorted([web.title, port.title])
    assert all(f.fingerprint is None for f in n2.findings)


def test_line_drift_suppression_holds():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target, source = "http://app.test", "/src"
        old = normalized(code_finding("app.py:15"))
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, [old.to_dict()], tools=[{"tool": "semgrep", "status": "ok"}])
        assert old.id.startswith("SA-") and old.fingerprint.startswith("FP-")
        assert h.suppress(a, old.id, "accepted", "known false alarm", days=None) is True

        # same code moved from line 15 to line 22 -> new finding id, same fingerprint
        moved = normalized(code_finding("app.py:22"))
        assert moved.id != old.id and moved.fingerprint == old.fingerprint
        b = h.start_scan(target, source, "standard")
        h.finish_scan(b, [moved.to_dict()], tools=[{"tool": "semgrep", "status": "ok"}])
        got = h.get_scan(b)
        assert got["suppressed"] == 1
        flag = got["findings"][0]["suppressed"]
        assert flag["status"] == "accepted" and flag["reason"] == "known false alarm" and flag["expires"] is None
        # match_suppressions is exposed for cli/trends callers
        matches = h.match_suppressions([moved.to_dict()], target, source)
        assert list(matches) == [moved.id] and matches[moved.id]["status"] == "accepted"
        assert h.match_suppressions([moved.to_dict()], "http://other.test", source) == {}
        # a different rule/evidence in the same file does not match by fingerprint
        other = normalized(code_finding("app.py:22", rule_id="configs.sql-injection", evidence="cursor.execute(input())",
                                        title="SQL injection", cwe=["CWE-89"]))
        assert other.fingerprint != old.fingerprint and other.id not in h.match_suppressions([other.to_dict()], target, source)

        # stored suppression row carries fingerprint/title/severity for the manager
        rows = h.list_suppressions()
        assert len(rows) == 1 and rows[0]["fingerprint"] == old.fingerprint
        assert rows[0]["title"] == "Command injection" and rows[0]["severity"] == "High"
        assert rows[0]["finding_id"] == old.id and rows[0]["expired"] is False and rows[0]["days_remaining"] is None


def test_duplicate_snippet_ambiguity_guard():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target, source = "http://app.test", "/src"
        f1 = normalized(code_finding("app.py:10"))
        f2 = normalized(code_finding("app.py:20"))
        assert f1.id != f2.id and f1.fingerprint == f2.fingerprint, "identical calls share one fingerprint"
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, [f1.to_dict(), f2.to_dict()])
        assert h.suppress(a, f1.id, "accepted", "only the first call") is True
        got = h.get_scan(a)
        flagged = sorted(f["id"] for f in got["findings"] if "suppressed" in f)
        assert flagged == [f1.id], "the second identical call must not hide behind the first suppression"
        assert got["suppressed"] == 1

        # both lines moved: neither id matches, fingerprint is shared -> ambiguous, neither is hidden
        m1 = normalized(code_finding("app.py:30"))
        m2 = normalized(code_finding("app.py:40"))
        assert m1.fingerprint == m2.fingerprint == f1.fingerprint
        b = h.start_scan(target, source, "standard")
        h.finish_scan(b, [m1.to_dict(), m2.to_dict()])
        got_b = h.get_scan(b)
        assert got_b["suppressed"] == 0
        assert all("suppressed" not in f for f in got_b["findings"])


def test_suppress_bulk_and_validation():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target, source = "http://bulk.test", "/src"
        fs = [normalized(code_finding(f"app.py:{10 + i}", title=f"Issue {i}", evidence=f"bad_call_{i}()",
                                      rule_id=f"rule.{i}")) for i in range(4)]
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, [f.to_dict() for f in fs])
        raises_value_error(h.suppress_bulk, a, [], "accepted", "x")
        raises_value_error(h.suppress_bulk, a, [f"id-{i}" for i in range(501)], "accepted", "x")
        raises_value_error(h.suppress_bulk, a, [fs[0].id], "ignore", "x")
        assert h.suppress_bulk(9999, [fs[0].id], "accepted", "x") == 0
        assert h.suppress_bulk(a, ["nope", "also-nope"], "accepted", "x") == 0
        assert h.get_scan(a)["suppressed"] == 0

        n = h.suppress_bulk(a, [fs[0].id, "unknown", fs[1].id, fs[0].id], "accepted", "bulk accepted", days=7)
        assert n == 2, "duplicates collapse, unknown ids are ignored"
        got = h.get_scan(a)
        assert sorted(f["id"] for f in got["findings"] if "suppressed" in f) == sorted([fs[0].id, fs[1].id])
        assert got["suppressed"] == 2
        for fid in (fs[0].id, fs[1].id):
            row = next(r for r in h.list_suppressions() if r["finding_id"] == fid)
            assert row["reason"] == "bulk accepted" and row["status"] == "accepted"
            assert row["title"] and row["severity"] == "High" and row["fingerprint"].startswith("FP-")
            assert row["expires"] is not None and row["days_remaining"] in (7, 8)
        # false-positive bulk on the remaining findings
        assert h.suppress_bulk(a, [fs[2].id, fs[3].id], "false_positive", "fp") == 2
        assert h.get_scan(a)["suppressed"] == 4
        # suppress_bulk does not touch scans of another target
        other = h.start_scan("http://other.test", source, "standard")
        h.finish_scan(other, [fs[0].to_dict()])
        assert h.get_scan(other)["suppressed"] == 0


def test_list_suppressions_filters_and_expiry_boundary():
    with tempfile.TemporaryDirectory() as d:
        db = Path(d) / "h.db"
        h = ScanHistory(db)
        target, source = "http://app.test", "C:\\src\\proj"
        fs = [normalized(code_finding(f"app.py:{10 + i}", title=f"Issue {i}", evidence=f"call_{i}()",
                                      rule_id=f"rule.{i}")) for i in range(5)]
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, [f.to_dict() for f in fs])
        assert h.suppress(a, fs[0].id, "accepted", "expired one", days=1)
        assert h.suppress(a, fs[1].id, "false_positive", "soon", days=1)
        assert h.suppress(a, fs[2].id, "accepted", "ten days", days=10)
        assert h.suppress(a, fs[3].id, "accepted", "forever")
        assert h.suppress(a, fs[4].id, "false_positive", "about to expire", days=1)
        now = time.time()
        with closing(sqlite3.connect(db)) as c, c:
            c.execute("UPDATE suppressions SET expires=? WHERE finding_id=?", (now - 1, fs[0].id))
            c.execute("UPDATE suppressions SET expires=? WHERE finding_id=?", (now + 60, fs[4].id))
        rows = h.list_suppressions()
        assert len(rows) == 5
        created = [r["created"] for r in rows]
        assert all(created[i] >= created[i + 1] for i in range(len(created) - 1)), "created DESC"
        by_id = {r["finding_id"]: r for r in rows}
        assert by_id[fs[0].id]["expired"] is True and by_id[fs[0].id]["days_remaining"] == 0
        assert by_id[fs[1].id]["expired"] is False and by_id[fs[1].id]["days_remaining"] == 1
        assert by_id[fs[2].id]["expired"] is False and by_id[fs[2].id]["days_remaining"] == 10
        assert by_id[fs[3].id]["expired"] is False and by_id[fs[3].id]["days_remaining"] is None
        assert by_id[fs[4].id]["expired"] is False and by_id[fs[4].id]["days_remaining"] == 1
        for r in rows:
            assert target in r["label"] and "proj" in r["label"]

        # expired row does not apply when reading the scan, the still-active ones do
        flagged = sorted(f["id"] for f in h.get_scan(a)["findings"] if "suppressed" in f)
        assert flagged == sorted([fs[1].id, fs[2].id, fs[3].id, fs[4].id])

        assert {r["finding_id"] for r in h.list_suppressions(include_expired=False)} == {fs[1].id, fs[2].id, fs[3].id, fs[4].id}
        assert {r["finding_id"] for r in h.list_suppressions(status="false_positive")} == {fs[1].id, fs[4].id}
        assert {r["finding_id"] for r in h.list_suppressions(status="false_positive", include_expired=False)} == {fs[1].id, fs[4].id}
        assert len(h.list_suppressions(target="app.test")) == 5
        assert len(h.list_suppressions(target="APP.TEST")) == 5, "target filter matches target_url substring"
        assert len(h.list_suppressions(target="src\\proj")) == 5, "target filter matches source_path substring"
        assert h.list_suppressions(target="nowhere") == []
        # expiring_within_days: only active rows with an expiry inside the window
        within = {r["finding_id"] for r in h.list_suppressions(expiring_within_days=2)}
        assert within == {fs[1].id, fs[4].id}
        assert {r["finding_id"] for r in h.list_suppressions(expiring_within_days=10)} == {fs[1].id, fs[2].id, fs[4].id}
        assert h.list_suppressions(expiring_within_days=0) == []
        raises_value_error(h.list_suppressions, status="ignore")


def test_revoke_suppressions_unicode_windows_paths():
    with tempfile.TemporaryDirectory() as d:
        h = ScanHistory(Path(d) / "h.db")
        target = "http://app.test"
        source = "C:\\Users\\\u015amie\u0107\\projekt \u0105\u0119"  # Windows backslashes + non-ASCII
        f1 = normalized(code_finding("app.py:1", title="One", evidence="one()", rule_id="r.1"))
        f2 = normalized(code_finding("app.py:2", title="Two", evidence="two()", rule_id="r.2"))
        a = h.start_scan(target, source, "standard")
        h.finish_scan(a, [f1.to_dict(), f2.to_dict()])
        assert h.suppress_bulk(a, [f1.id, f2.id], "accepted", "keep") == 2
        rows = h.list_suppressions(target="\u015amie\u0107")
        assert len(rows) == 2 and all(r["source_path"] == source for r in rows)
        assert all(source in r["label"] for r in rows)

        raises_value_error(h.revoke_suppressions, [{"target_url": target, "source_path": source}] * 501)
        raises_value_error(h.revoke_suppressions, [{"target_url": target, "source_path": source, "finding_id": f1.id},
                                                   {"target_url": target, "source_path": source}])
        assert len(h.list_suppressions()) == 2, "validation failure leaves rows untouched"
        assert h.revoke_suppressions([]) == 0

        deleted = h.revoke_suppressions([
            {"target_url": target, "source_path": source, "finding_id": f1.id},
            {"target_url": target, "source_path": source, "finding_id": "missing"},
        ])
        assert deleted == 1
        assert h.get_scan(a)["suppressed"] == 1
        assert h.revoke_suppressions([{"target_url": target, "source_path": source, "finding_id": f2.id}]) == 1
        assert h.list_suppressions() == [] and h.get_scan(a)["suppressed"] == 0


if __name__ == "__main__":
    test_compute_fingerprint_and_dict_helper()
    test_normalizer_exclude_fn()
    test_line_drift_suppression_holds()
    test_duplicate_snippet_ambiguity_guard()
    test_suppress_bulk_and_validation()
    test_list_suppressions_filters_and_expiry_boundary()
    test_revoke_suppressions_unicode_windows_paths()
    print("ok")
