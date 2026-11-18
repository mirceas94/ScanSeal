"""HTML report: escaping of scan-controlled text, link safety, ordering, empty report."""
import os
import re
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.report_html import render_html, write_html

XSS = '<script>alert(1)</script>'


def F(**kw):
    return {"severity": "Medium", "title": "T", "description": "", **kw}


def test_scan_text_is_escaped_everywhere():
    f = F(title=XSS, description=XSS, remediation=XSS, evidence=XSS, endpoint=XSS, cwe_ids=[XSS],
          tool_source=[XSS], references=[XSS])
    html = render_html([f], target=XSS, tool_status=[{"tool": XSS, "status": XSS, "findings": 0, "detail": XSS}])
    assert XSS not in html and "&lt;script&gt;" in html
    assert "<script" not in html.lower()


def test_only_http_links_become_anchors():
    html = render_html([F(references=["javascript:alert(1)", 'https://x.test/?a="b"', "ftp://x"])])
    assert 'href="javascript' not in html and 'href="ftp' not in html
    assert 'href="https://x.test/?a=&quot;b&quot;"' in html


def test_worst_first_counts_and_fix_first():
    fs = [F(severity="Low", title="low", remediation="patch it"), F(severity="Critical", title="crit", remediation="patch it"),
          F(severity="High", title="high", remediation="other")]
    html = render_html(fs)
    assert html.index(">crit<") < html.index(">high<") < html.index(">low<")
    assert "the worst is <b>Critical</b>" in html and "(+1 similar)" in html
    assert re.search(r"<b[^>]*>1</b><span>Critical</span>", html)


def test_unknown_severity_and_long_evidence():
    html = render_html([F(severity="weird", evidence="x" * 5000)])
    assert 'class="badge Info"' in html and "(truncated)" in html


def test_empty_report_and_write():
    assert "No findings were reported" in render_html([])
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "r.html")
        write_html([F()], p, target="http://x")
        assert open(p, encoding="utf-8").read().startswith("<!DOCTYPE html>")


if __name__ == "__main__":
    for t in (test_scan_text_is_escaped_everywhere, test_only_http_links_become_anchors,
              test_worst_first_counts_and_fix_first, test_unknown_severity_and_long_evidence,
              test_empty_report_and_write):
        t()
    print("all ok")
