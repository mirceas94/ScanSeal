"""Plan 9.9: scan a GitHub repository by URL. URL validation, the exact clone command, size cap, cleanup, startup sweep,
and the history identity (ids and shown paths do not depend on the temporary clone folder)."""
import asyncio
import os
import stat
import subprocess
import sys
import tempfile
import urllib.error
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners import repo
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.data_types import Finding, Severity
from scanners.events import ScanCancelled, ScanContext, WatchStopped
from scanners.normalize import FindingNormalizer
from scanners.orchestrator import SecurityAgentOrchestrator
from scanners.scan_config import ScanConfig
from tools import binpath

# --- URL table: accepted ones come back canonical, everything else is refused
for url, want in {
    "https://github.com/a/b": "https://github.com/a/b",
    "https://github.com/a/b.git": "https://github.com/a/b",
    "https://github.com/a/b/": "https://github.com/a/b",
    "HTTPS://GitHub.com/Octo-Cat/Hello.World": "https://github.com/octo-cat/hello.world",
}.items():
    assert repo.parse_repo_url(url) == want, url
for bad in ["", "   ", "github.com/a/b", "http://github.com/a/b", "file:///c:/x", "ssh://git@github.com/a/b", "git@github.com:a/b",
            "https://github.com.evil.com/a/b", "https://evil.com/github.com/a/b", "https://user:tok@github.com/a/b",
            "https://user@github.com/a/b", "https://github.com:443/a/b", "https://github.com:8080/a/b", "https://github.com/a/b/tree/main",
            "https://github.com/a", "https://github.com/", "https://github.com", "https://github.com/a/b?x=1", "https://github.com/a/b#frag",
            "https://github.com/-a/b", "https://github.com/a/-b", "https://github.com/a/..", "https://github.com/a/.", "https://github.com/../b",
            "https://github.com/a b/c", "https://github.com/a/b\nx", "https://gist.github.com/a/b", "https://github.com/a_b/c",
            "https://github.com/a/" + "x" * 101]:
    try:
        repo.parse_repo_url(bad)
        raise SystemExit(f"FAIL: must be refused: {bad!r}")
    except repo.RepoError:
        pass

# --- the clone command: fixed list, hardening flags, URL only after `--`
cmd, env = repo.clone_command("git", "https://github.com/a/b", "D:\\dest", "D:\\empty", shallow=False)
for flag in ("protocol.allow=never", "protocol.https.allow=always", "credential.helper=", "core.hooksPath=D:\\empty", "core.symlinks=false",
             "core.longpaths=true", "core.fsmonitor=false", "--no-recurse-submodules", "--template=D:\\empty"):
    assert flag in cmd, flag
assert cmd[-3:] == ["--", "https://github.com/a/b", "D:\\dest"] and "--depth" not in cmd, cmd
assert cmd.index("clone") > cmd.index("core.fsmonitor=false"), "-c options come before the subcommand"
assert env["GIT_TERMINAL_PROMPT"] == "0" and env["GCM_INTERACTIVE"] == "never" and env["GIT_LFS_SKIP_SMUDGE"] == "1" and env["GIT_CONFIG_GLOBAL"] == os.devnull
assert "--depth" in repo.clone_command("git", "https://github.com/a/b", "d", "e", shallow=True)[0]

# --- size cap: asked before cloning; unknown repo and big repo refused
def api(kb=None, err=None):
    def get(url):
        assert url == "https://api.github.com/repos/a/b", url
        if err:
            raise err
        return {"size": kb}
    return get
assert repo.check_size("https://github.com/a/b", api(1024)) == 1024
for get, word in ((api(repo.MAX_KB + 1), "limit"), (api(err=urllib.error.HTTPError("u", 404, "nf", {}, None)), "not found")):
    try:
        repo.check_size("https://github.com/a/b", get)
        raise SystemExit(f"FAIL: {word}")
    except repo.RepoError as e:
        assert word in str(e), e
# size unknown (hourly limit used up, other HTTP error, offline): not refused, the clone is capped while it runs
for get in (api(err=urllib.error.HTTPError("u", 403, "rl", {"X-RateLimit-Reset": "1794927417"}, None)),
            api(err=urllib.error.HTTPError("u", 500, "x", {}, None)), api(err=OSError("offline"))):
    assert repo.check_size("https://github.com/a/b", get) is None

root = Path(tempfile.mkdtemp()) / "repos"
def ok_runner(cmd, ctx=None, timeout=0, env=None, watch=None):
    return subprocess.CompletedProcess(cmd, 0, "", "")
ran = []
def spy(cmd, ctx=None, timeout=0, env=None, watch=None):
    ran.append(cmd)
    return ok_runner(cmd)
try:
    repo.clone("https://github.com/a/b", None, root=root, runner=spy, size_get=api(repo.MAX_KB + 1), git="git")
    raise SystemExit("FAIL: a big repo must be refused")
except repo.RepoError:
    assert ran == [], "refused before git ever started"
d = repo.clone("https://github.com/a/b", None, root=root, runner=spy, size_get=api(10), git="git")
assert d.parent == root and ran and ran[0][-2] == "https://github.com/a/b" and ran[0][-1] == str(d)
repo.remove_tree(d)
# a failed or crashed clone leaves no folder behind
before = set(root.iterdir())
for runner, exc in ((lambda *a, **k: subprocess.CompletedProcess(a[0], 128, "", "fatal: nope\n"), repo.RepoError),
                    (lambda *a, **k: (_ for _ in ()).throw(ScanCancelled()), ScanCancelled),
                    (lambda *a, **k: (_ for _ in ()).throw(subprocess.TimeoutExpired("git", 1)), repo.RepoError)):
    try:
        repo.clone("https://github.com/a/b", None, root=root, runner=runner, size_get=api(10), git="git")
        raise SystemExit("FAIL: must raise")
    except exc:
        assert set(root.iterdir()) == before, "folder left behind"

# size unknown: the clone starts and logs it; a folder that grows past the cap stops the clone and is deleted
logs = []
class Ctx:
    log = staticmethod(logs.append)
unknown = api(err=OSError("offline"))
d = repo.clone("https://github.com/a/b", Ctx, root=root, runner=spy, size_get=unknown, git="git")
assert any("could not be checked" in m for m in logs), logs
repo.remove_tree(d)
big = []
def growing(cmd, ctx=None, timeout=0, env=None, watch=None):
    dest = Path(cmd[-1])
    (dest / "pack").write_bytes(b"x" * 2048)
    big.append(repo.dir_over(dest, 1))          # 2 KB over a 1 KB limit
    assert repo.dir_over(dest, 10) is False
    repo.MAX_KB, old = 1, repo.MAX_KB
    try:
        assert watch is not None and watch() is True
    finally:
        repo.MAX_KB = old
    raise WatchStopped()
try:
    repo.clone("https://github.com/a/b", None, root=root, runner=growing, size_get=unknown, git="git")
    raise SystemExit("FAIL: a clone over the cap must stop")
except repo.RepoError as e:
    assert "larger than" in str(e) and big == [True], e
    assert [p.name for p in root.iterdir()] == ["_empty"], "folder left behind"

# --- cleanup after complete, cancelled and crashed scans, with a read-only file inside (git objects are)
def fake_clone(canonical, ctx=None, shallow=False):
    d = Path(tempfile.mkdtemp(dir=root))
    f = d / ".git" / "objects" / "ab" / "cd"
    f.parent.mkdir(parents=True)
    f.write_text("x")
    os.chmod(f, stat.S_IREAD)
    made.append(d)
    return d
real_clone, repo.clone = repo.clone, fake_clone
made = []
class Orch(SecurityAgentOrchestrator):
    outcome = "ok"
    async def _scan(self, ctx, checked=False):
        assert self.config.source_path == str(made[-1]) and checked and os.path.isdir(self.config.source_path)
        if self.outcome == "cancel":
            raise ScanCancelled()
        if self.outcome == "crash":
            raise RuntimeError("boom")
        return []
db = Path(tempfile.mkdtemp()) / "h.db"
hist = []
for outcome in ("ok", "crash", "cancel"):
    o = Orch(config=ScanConfig(repo_url="https://github.com/A/B.git", shallow=True), output_dir=Path(tempfile.mkdtemp()), history_db=db)
    Orch.outcome = outcome
    ev = []
    try:
        asyncio.run(o.run_full_scan(ScanContext(on_event=ev.append)))
    except (RuntimeError, ScanCancelled):
        assert outcome != "ok"
    assert not os.path.exists(made[-1]), f"clone left behind after {outcome}"
    assert any(e.type == "log" and e.message == "Deleted cloned repository" for e in ev), (outcome, ev)
assert o.config.repo_url == "https://github.com/a/b", "canonical url"
# a clone refused or failed ends the history row as failed, nothing left behind
def bad_clone(canonical, ctx=None, shallow=False):
    raise repo.RepoError("Repository not found.")
repo.clone = bad_clone
o = Orch(config=ScanConfig(repo_url="https://github.com/a/b"), output_dir=Path(tempfile.mkdtemp()), history_db=db)
try:
    asyncio.run(o.run_full_scan(ScanContext()))
    raise SystemExit("FAIL")
except RuntimeError as e:
    assert "not found" in str(e)
from scanners.history import ScanHistory
rows = ScanHistory(db).list_scans()
assert {r["source_path"] for r in rows} == {"https://github.com/a/b"}, rows        # identity = the URL, never the clone folder
assert len(rows) == 4 and {"failed", "cancelled"} <= {r["status"] for r in rows}, rows      # the wrapper closes what it owns (stubbed _scan closes none)
repo.clone = real_clone

# --- startup sweep: removes the children of repos/, nothing outside
outside = Path(tempfile.mkdtemp()) / "keep.txt"
outside.write_text("keep")
old = fake_clone("x")
(root / "_empty").mkdir(exist_ok=True)
repo.sweep(root)
assert not old.exists() and not any(root.iterdir()) and outside.exists()
repo.sweep(root / "missing")        # no folder: nothing to do

# --- the gate: both given, bad url, no git
def gate(**kw):
    try:
        check_scan_allowed(ScanConfig(**kw))
        return None
    except AuthorizationError as e:
        return str(e)
real_which = binpath.which
binpath.which = lambda name: "git"
assert gate(repo_url="https://github.com/a/b") is None
assert "not both" in gate(repo_url="https://github.com/a/b", source_path=tempfile.mkdtemp())
assert gate(repo_url="https://evil.com/a/b") and gate(repo_url="http://github.com/a/b")
binpath.which = lambda name: None
assert "git is not installed" in gate(repo_url="https://github.com/a/b")
binpath.which = real_which

# --- ids and shown paths do not depend on where the clone was
def run_in(clone_root):
    n = FindingNormalizer(clone_root, strip_root=True)
    f = Finding(id="x", severity=Severity.HIGH, title="Hardcoded secret", scanner_name="gitleaks", rule_id="aws",
                file_path=os.path.join(clone_root, "src", "app.py"), line_number=3,
                location=os.path.join(clone_root, "src", "app.py") + ":3", cwe_ids=["CWE-798"])
    out, _ = n.add(f, "sast")
    return out
a, b = run_in(os.path.join(tempfile.mkdtemp(), "r-aaa")), run_in(os.path.join(tempfile.mkdtemp(), "r-bbb"))
assert a.id == b.id, (a.id, b.id)
assert a.file_path == b.file_path == os.path.join("src", "app.py") and a.location == b.location == os.path.join("src", "app.py") + ":3", (a.file_path, a.location)
print("ok")
