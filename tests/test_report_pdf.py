"""PDF report: browser lookup, error paths, command line (no real browser needed); one real print if Edge/Chrome exists."""
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import scanners.report_pdf as rp

F = [{"severity": "High", "title": "T", "description": "d", "remediation": "r"}]


def test_no_browser_is_a_clear_error():
    old = rp.find_browser
    rp.find_browser = lambda: None
    try:
        rp.write_pdf(F, "x.pdf")
        raise AssertionError("no error")
    except rp.PdfError as e:
        assert "Edge, Google Chrome or Chromium" in str(e)
    finally:
        rp.find_browser = old


def test_command_uses_private_profile_and_no_pdf_means_error():
    seen = {}
    old_find, old_run = rp.find_browser, rp.subprocess.run
    rp.find_browser = lambda: "BROWSER"

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        class R: pass
        return R()
    rp.subprocess.run = fake_run
    try:
        with tempfile.TemporaryDirectory() as d:
            try:
                rp.write_pdf(F, os.path.join(d, "o.pdf"))
                raise AssertionError("no error")
            except rp.PdfError as e:
                assert "did not produce" in str(e)
            assert not os.path.exists(os.path.join(d, "o.pdf"))
    finally:
        rp.find_browser, rp.subprocess.run = old_find, old_run
    c = seen["cmd"]
    assert c[0] == "BROWSER" and any(a.startswith("--user-data-dir=") for a in c)
    assert any(a.startswith("--print-to-pdf=") for a in c) and c[-1].startswith("file:///")


def test_real_print_when_a_browser_exists():
    if not rp.find_browser():
        return
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "r.pdf")
        rp.write_pdf(F, p, target="http://x")
        assert open(p, "rb").read(5) == b"%PDF-"


if __name__ == "__main__":
    for t in (test_no_browser_is_a_clear_error, test_command_uses_private_profile_and_no_pdf_means_error,
              test_real_print_when_a_browser_exists):
        t()
    print("all ok")
