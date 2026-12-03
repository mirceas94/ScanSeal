"""Plan 9.14: Katana crawler adapter. Fake runner and a sample shaped like `katana -jsonl` (no install needed)."""
import asyncio
import json
import os
import subprocess
import sys
import tempfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.scan_config import ScanConfig
from tools.adapters import ADAPTERS, adapters_for
from tools.adapters.dalfox import DalfoxAdapter
from tools.adapters.katana import KatanaAdapter, keep_urls
import tools.adapters.nuclei as nuclei_mod
from tools.adapters.nuclei import NucleiAdapter

nuclei_mod.has_templates = lambda: True     # CI has no ~/nuclei-templates; these checks are about the command line
from tools.adapters.sqlmap import SqlmapAdapter
from tools.registry import BY_NAME, DOWNLOADS

T = "http://app.test:8080/"
LINES = [json.dumps({"request": {"endpoint": u}}) for u in (
    "http://app.test:8080/", "http://app.test:8080/search?q=a", "http://app.test:8080/search?q=b",     # same names: one URL
    "http://app.test:8080/item?id=1&cat=x#top", "http://other.test/search?q=1",                      # off-host
    "https://evil.example/x?y=1", "ftp://app.test/f", "javascript:alert(1)", "http://app.test:8080/about")]


def run_parse(lines, cfg):
    a = KatanaAdapter(cfg)
    wd = tempfile.mkdtemp()
    cmd = a.build_cmd("katana", T, wd)
    with open(a._out, "w") as f:
        f.write("\n".join(lines) + "\n")
    assert a.parse(subprocess.CompletedProcess(cmd, 0, "", ""), wd) == []
    return cmd


# --- registration and command: active tool, same host (fqdn scope), depth/time/rate limits
assert ADAPTERS["katana"] is KatanaAdapter and BY_NAME["katana"].active and BY_NAME["katana"].phase == "dast"
assert DOWNLOADS["katana"].member == "katana.exe" and DOWNLOADS["katana"].url.endswith(".zip")
cmd = KatanaAdapter(ScanConfig()).build_cmd("katana", T, "")
assert cmd[cmd.index("-fs") + 1] == "fqdn" and "-ct" in cmd and "-d" in cmd and "-rl" in cmd and "-jsonl" in cmd, cmd
order = [a.name for a in adapters_for("dast", ScanConfig(profile="deep"))]
assert order.index("katana") < order.index("dalfox"), "katana runs before the tools that use its URLs"

# --- off-host, wrong scheme, duplicates and fragments are dropped; the scope list can allow a second host
cfg = ScanConfig(target_url=T)
run_parse(LINES, cfg)
assert cfg.crawled == ["http://app.test:8080/", "http://app.test:8080/search?q=a", "http://app.test:8080/item?id=1&cat=x",
                       "http://app.test:8080/about"], cfg.crawled
assert keep_urls(["http://other.test/x"], T, ["other.test"], 10) == ["http://other.test/x"]
assert keep_urls(["http://sub.app.test/x"], T, ["*.app.test"], 10) == ["http://sub.app.test/x"]
assert keep_urls(["http://sub.app.test/x"], T, [], 10) == [], "a subdomain is another host"

# --- the cap holds
many = [json.dumps({"request": {"endpoint": f"http://app.test:8080/p{i}"}}) for i in range(500)]
cfg = ScanConfig(target_url=T)
run_parse(many, cfg)
assert len(cfg.crawled) == 100
deep = ScanConfig(target_url=T, profile="deep")
run_parse(many, deep)
assert len(deep.crawled) == 300 and KatanaAdapter(deep).timeout > KatanaAdapter(cfg).timeout
cfg = ScanConfig(target_url=T)
run_parse(["not json {", "http://app.test:8080/plain", ""], cfg)     # plain URL lines and junk do not break it
assert cfg.crawled == ["http://app.test:8080/plain"]

# --- the crawled URLs reach the next tools' commands
cfg = ScanConfig(target_url=T)
run_parse(LINES, cfg)
wd = tempfile.mkdtemp()
d = DalfoxAdapter(cfg).build_cmd("dalfox", T, wd)
assert d[d.index("-i") + 1] == "file" and d[d.index("-i") + 2] == os.path.join(wd, "urls.txt"), d
urls = open(os.path.join(wd, "urls.txt")).read().split()
assert urls == [T, "http://app.test:8080/search?q=a", "http://app.test:8080/item?id=1&cat=x"], "only URLs with parameters (plus the target)"
wd = tempfile.mkdtemp()
s = SqlmapAdapter(cfg).build_cmd("sqlmap", T, wd)
assert s[s.index("-m") + 1] == os.path.join(wd, "urls.txt") and "-u" not in s and "--crawl" not in s, s
wd = tempfile.mkdtemp()
n = NucleiAdapter(cfg).build_cmd("nuclei", T, wd)
assert n[n.index("-l") + 1] == os.path.join(wd, "urls.txt") and "-u" not in n, n
assert len(open(os.path.join(wd, "urls.txt")).read().split()) == 4, "nuclei gets every crawled page"

# --- without a crawl the three behave as before
plain = ScanConfig(target_url=T)
assert DalfoxAdapter(plain).build_cmd("dalfox", T, tempfile.mkdtemp())[2] == T
assert SqlmapAdapter(plain).build_cmd("sqlmap", T, tempfile.mkdtemp())[1:3] == ["-u", T]
assert NucleiAdapter(plain).build_cmd("nuclei", T, tempfile.mkdtemp())[1:3] == ["-u", T]
nop = ScanConfig(target_url=T)
run_parse(["http://app.test:8080/about"], nop)       # a crawl with no parameters leaves Dalfox and SQLMap on the target
assert DalfoxAdapter(nop).build_cmd("dalfox", T, tempfile.mkdtemp())[2] == T
assert SqlmapAdapter(nop).build_cmd("sqlmap", T, tempfile.mkdtemp())[1:3] == ["-u", T]

# --- no crawl without consent: off in Quick, and switching it on counts as active so a remote host needs the confirmation
quick = ScanConfig(profile="quick")
assert not KatanaAdapter(quick).enabled(quick)
q = ScanConfig(target_url="http://203.0.113.5/", profile="quick", tools={"katana": True})
try:
    check_scan_allowed(q)
    raise AssertionError("katana switched on without confirmation")
except AuthorizationError:
    pass
q.authorized = True
check_scan_allowed(q)

# --- run(): missing without the tool; with a fake runner it ends ok and fills config.crawled
with mock.patch("tools.adapters.base.resolve", return_value=None):
    k = KatanaAdapter(ScanConfig())
    asyncio.run(k.run(T))
    assert k.status["status"] == "missing", k.status
cfg = ScanConfig(target_url=T)


async def fake_run(cmd, ctx, timeout=None, cwd=None):
    open(cmd[cmd.index("-o") + 1], "w").write("\n".join(LINES))
    return subprocess.CompletedProcess(cmd, 0, "", "")


with mock.patch("tools.adapters.base.resolve", return_value="katana.exe"), mock.patch("tools.adapters.base.arun_cmd", fake_run):
    k = KatanaAdapter(cfg)
    got = asyncio.run(k.run(T))
assert got == [] and k.status["status"] == "ok" and len(cfg.crawled) == 4, (k.status, cfg.crawled)
print("ok")
