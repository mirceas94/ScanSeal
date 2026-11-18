"""ffuf / feroxbuster adapters on output shaped like the real tools (no install needed)."""
import json
import os
import subprocess
import sys
import tempfile
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.data_types import Severity
from scanners.normalize import FindingNormalizer
from tools.adapters.discovery import WORDLIST, classify
from tools.adapters.feroxbuster import FeroxbusterAdapter
from tools.adapters.ffuf import FfufAdapter

BASE = "http://127.0.0.1:8766"
HITS = [("/user", 200, 109), ("/.env", 200, 40), ("/admin", 200, 900), ("/.git/HEAD", 403, 10)]


def parse(adapter, text):
    with tempfile.TemporaryDirectory() as d:
        adapter.build_cmd("x", BASE, d)
        with open(adapter._out, "w") as f:
            f.write(text)
        return adapter.parse(subprocess.CompletedProcess([], 0, "", ""), d)


def ffuf_out():
    return json.dumps({"results": [{"url": BASE + p, "status": s, "length": n, "input": {"FUZZ": p[1:]}} for p, s, n in HITS]})


def ferox_out():
    lines = [{"type": "configuration", "target_url": BASE + "/"}]
    lines += [{"type": "response", "url": BASE + p, "status": s, "content_length": n} for p, s, n in HITS]
    lines += [{"type": "response", "url": BASE + "/user", "status": 200, "content_length": 109},  # recursion repeat
              {"type": "statistics", "requests": 5}]
    return "\n".join(json.dumps(x) for x in lines)


def test_classify():
    assert classify(BASE + "/.env", 200)[1] == Severity.MEDIUM and classify(BASE + "/.env", 200)[2] == [538]
    assert classify(BASE + "/backup.sql", 200)[1] == Severity.MEDIUM
    assert classify(BASE + "/admin", 200)[1] == Severity.LOW
    assert classify(BASE + "/.git/HEAD", 403)[1] == Severity.INFO  # denied = not exposed
    assert classify(BASE + "/user", 200)[0] == "Discovered path: /user"


def test_parse_both():
    a, b = parse(FfufAdapter(), ffuf_out()), parse(FeroxbusterAdapter(), ferox_out())
    assert len(a) == 4 and len(b) == 4  # ferox repeat + non-response lines dropped
    assert {f.title for f in a} == {f.title for f in b}
    env = next(f for f in a if "/.env" in f.title)
    assert env.severity == Severity.MEDIUM and env.cwe_ids == ["CWE-538"] and env.location == BASE + "/.env"
    assert env.tool_source == ["ffuf"] and env.evidence == "HTTP 200, 40 bytes"


def test_no_output_file_means_no_findings():
    for ad in (FfufAdapter(), FeroxbusterAdapter()):
        with tempfile.TemporaryDirectory() as d:
            ad.build_cmd("x", BASE, d)
            assert ad.parse(subprocess.CompletedProcess([], 0, "", ""), d) == []


def test_two_tools_merge_to_one_finding():
    n = FindingNormalizer()
    for f in parse(FfufAdapter(), ffuf_out()):
        n.add(f, "dast")
    for f in parse(FeroxbusterAdapter(), ferox_out()):
        n.add(f, "dast")
    assert len(n.findings) == 4 and all(len(f.tool_source) == 2 for f in n.findings)


def test_cmds():
    assert os.path.isfile(WORDLIST)
    fc = FfufAdapter(SimpleNamespace(profile="standard")).build_cmd("ffuf", BASE + "/", ".")
    assert fc[fc.index("-u") + 1] == BASE + "/FUZZ" and "-ac" in fc and "-noninteractive" in fc
    std, deep = (FeroxbusterAdapter(SimpleNamespace(profile=p)).build_cmd("ferox", BASE, ".") for p in ("standard", "deep"))
    assert std[std.index("-d") + 1] == "2" and deep[deep.index("-d") + 1] == "3" and "--no-state" in std


if __name__ == "__main__":
    for t in (test_classify, test_parse_both, test_no_output_file_means_no_findings,
              test_two_tools_merge_to_one_finding, test_cmds):
        t()
    print("all ok")
