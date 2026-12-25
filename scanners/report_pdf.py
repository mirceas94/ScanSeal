"""
PDF report: the HTML report printed by headless Edge or Chrome (Edge ships with Windows 11), so there is no
extra Python dependency and the PDF matches the HTML report. All finding details are opened for print.
"""

import glob
import os
import pathlib
import shutil
import subprocess
import tempfile
import time
from typing import List, Optional

from scanners.report_html import render_html

_BROWSERS = (r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
             r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
             r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
             r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
             r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe")


class PdfError(RuntimeError):
    """The PDF could not be produced (message is safe to show the user)."""


def find_browser() -> Optional[str]:
    for pattern in _BROWSERS:
        hits = glob.glob(os.path.expandvars(pattern))
        if hits:
            return hits[0]
    return next((p for n in ("msedge", "chrome", "google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge")
                 if (p := shutil.which(n))), None)


def write_pdf(findings: List[dict], path: str, target: str = "", tool_status: Optional[List[dict]] = None,
              timeout: int = 90, enrichment: Optional[dict] = None,
              exclude_paths: Optional[List[str]] = None, excluded_count: int = 0) -> None:
    browser = find_browser()
    if not browser:
        raise PdfError("No Microsoft Edge, Google Chrome or Chromium found; export HTML instead and print it to PDF.")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:  # the browser may still hold its profile
        html = os.path.join(tmp, "report.html")
        with open(html, "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, target, tool_status, open_all=True, enrichment=enrichment,
                                 exclude_paths=exclude_paths, excluded_count=excluded_count))
        out = os.path.join(tmp, "report.pdf")
        cmd = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
               f"--user-data-dir={os.path.join(tmp, 'profile')}",  # never touches the user's browser profile
               f"--print-to-pdf={out}", pathlib.Path(html).as_uri()]
        try:
            subprocess.run(cmd, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise PdfError(f"The browser did not finish printing within {timeout} s.")
        for _ in range(100):    # Edge 157 exits before the file is written; wait up to 10 s for it
            if os.path.isfile(out) and os.path.getsize(out) >= 100:
                break
            time.sleep(0.1)
        else:
            raise PdfError("The browser did not produce a PDF.")
        shutil.copyfile(out, path)
