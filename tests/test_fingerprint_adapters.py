"""httpx adapter on output shaped like the real tools, plus the binary-lookup helpers."""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import tools.binpath as binpath
from scanners.data_types import Severity
from tools.adapters.httpx import HttpxAdapter

URL = "http://127.0.0.1:8766"
HTTPX = {"url": URL, "webserver": "BaseHTTP/0.6 Python/3.11.9", "tech": ["Python:3.11.9"], "failed": False}


def parse(adapter, text):
    with tempfile.TemporaryDirectory() as d:
        adapter.build_cmd("x", URL, d)
        if text is not None:
            with open(adapter._out, "w") as f:
                f.write(text)
        return adapter.parse(subprocess.CompletedProcess([], 0, "", ""), d)


def test_parse():
    h = parse(HttpxAdapter(), json.dumps(HTTPX) + "\n")
    assert len(h) == 1
    assert h[0].severity == Severity.INFO and h[0].title == "Technology fingerprint" and h[0].location == URL
    assert "Python 3.11.9" in h[0].evidence


def test_failed_or_empty_is_no_finding():
    assert parse(HttpxAdapter(), json.dumps({**HTTPX, "failed": True}) + "\n") == []
    assert parse(HttpxAdapter(), json.dumps({"url": URL, "failed": False}) + "\n") == []
    assert parse(HttpxAdapter(), None) == []


def test_candidates():
    assert binpath.candidates("definitely-not-a-tool-xyz") == []


def test_cmds():
    c = HttpxAdapter().build_cmd("httpx", URL, ".")
    assert c[c.index("-u") + 1] == URL and "-json" in c and "-duc" in c


if __name__ == "__main__":
    for t in (test_parse, test_failed_or_empty_is_no_finding,
              test_candidates, test_cmds):
        t()
    print("all ok")
