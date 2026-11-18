"""
Scan a GitHub repository by URL (plan 9.9).

The repository is untrusted input. Only https://github.com/<owner>/<repo> is accepted and only the rebuilt, canonical
URL ever reaches git. The clone is a fixed argument list with no shell, with hooks, templates, submodules, symlinks,
credential helpers, prompts and the user's own git config all switched off. It lands in a fresh folder under
~/.security-agent/repos that is deleted when the scan ends (and swept at startup), whatever the outcome.
"""
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, List, Optional, Tuple
from urllib.parse import urlsplit

from backend import tls
from scanners.events import WatchStopped, child_env, run_cmd

REPOS_DIR = Path.home() / ".security-agent" / "repos"
MAX_KB = 500 * 1024             # GitHub reports the repository size in KB; refuse above about 500 MB
CLONE_TIMEOUT = 900             # seconds; backstop for a clone the size check did not stop
_OWNER = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}")
_REPO = re.compile(r"[A-Za-z0-9._-]{1,100}")


class RepoError(ValueError):
    """The repository URL is refused, or the clone failed. The message is safe to show."""


def parse_repo_url(url: str) -> str:
    """The canonical https://github.com/<owner>/<repo> (lower case: GitHub ignores case) or RepoError."""
    url = (url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        raise RepoError("Repository URL is empty or contains whitespace or control characters.")
    try:
        p = urlsplit(url)
        p.port      # a bad port raises
    except ValueError:
        raise RepoError("Not a valid repository URL.")
    if p.scheme != "https" or p.netloc.lower() != "github.com":     # also refuses userinfo, a port and look-alike hosts
        raise RepoError("Only https://github.com/<owner>/<repo> is supported.")
    if p.query or p.fragment:
        raise RepoError("Give the plain repository address, without a query or fragment.")
    parts = p.path.strip("/").split("/") if p.path.count("/") else []
    if len(parts) != 2:
        raise RepoError("Give the repository address: https://github.com/<owner>/<repo> (no branch or folder).")
    owner, name = parts[0], parts[1][:-4] if parts[1].lower().endswith(".git") else parts[1]
    if not _OWNER.fullmatch(owner) or owner.endswith("-") or not _REPO.fullmatch(name) or name in (".", "..") or name.startswith("-"):
        raise RepoError("That owner or repository name is not valid.")
    return f"https://github.com/{owner}/{name}".lower()


def _api_json(url: str) -> dict:
    if not url.startswith("https://api.github.com/repos/"):
        raise ValueError("refused")
    req = urllib.request.Request(url, headers={"User-Agent": "security-agent", "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=15, context=tls.context()) as r:      # noqa: S310 (host checked above)
        return json.loads(r.read(1_000_000))


def check_size(canonical: str, get: Callable[[str], dict] = _api_json) -> Optional[int]:
    """Ask api.github.com for the repository size (KB) before cloning; refuse above MAX_KB. A missing or private
    repository (404) is refused. When the size cannot be learned (hourly limit used up, other HTTP error, offline) the
    answer is None: the clone goes ahead and is capped by folder size and time while it runs (dir_over)."""
    owner_repo = canonical.split("github.com/", 1)[1]
    try:
        kb = int(get(f"https://api.github.com/repos/{owner_repo}")["size"])
    except urllib.error.HTTPError as e:
        if e.code == 404:
            raise RepoError("Repository not found. Private repositories are not supported.")
        return None
    except Exception:
        return None
    if kb > MAX_KB:
        raise RepoError(f"The repository is about {kb // 1024} MB; the limit is {MAX_KB // 1024} MB.")
    return kb


def dir_over(path, limit_kb: Optional[int] = None) -> bool:
    """True when the folder holds more than limit_kb (default MAX_KB). Stops counting as soon as it is over."""
    limit, total, stack = (limit_kb or MAX_KB) * 1024, 0, [str(path)]
    while stack:
        try:
            with os.scandir(stack.pop()) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
                    else:
                        total += e.stat(follow_symlinks=False).st_size
                        if total > limit:
                            return True
        except OSError:
            pass
    return False


def clone_command(git: str, canonical: str, dest: str, empty: str, shallow: bool) -> Tuple[List[str], dict]:
    """The exact git command and environment. Only the canonical URL is passed, after `--`."""
    cmd = [git,
           "-c", "protocol.allow=never", "-c", "protocol.https.allow=always",
           "-c", "credential.helper=", "-c", f"core.hooksPath={empty}",
           "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.fsmonitor=false",
           "clone", "--no-recurse-submodules", f"--template={empty}", "--quiet"]
    if shallow:
        cmd += ["--depth", "1"]
    cmd += ["--", canonical, dest]
    env = {**child_env(), "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never", "GIT_LFS_SKIP_SMUDGE": "1",
           "GIT_CONFIG_GLOBAL": os.devnull}     # the user's own credential helper and url rewrites must not apply
    return cmd, env


def remove_tree(path) -> None:
    """Delete a clone. Git's object files are read-only on Windows, and a virus scanner may still hold one."""
    def fix(func, p, _exc):
        os.chmod(p, stat.S_IWRITE)
        func(p)
    for _ in range(5):
        if not os.path.exists(path):
            return
        try:
            shutil.rmtree(path, onerror=fix)
        except OSError:
            time.sleep(0.4)
    shutil.rmtree(path, ignore_errors=True)


def sweep(root: Path = REPOS_DIR) -> None:
    """At startup: delete clones an earlier run left behind. Only direct children of root are touched."""
    root = Path(root)
    if not root.is_dir():
        return
    base = root.resolve()
    for child in root.iterdir():
        try:
            if child.resolve().parent == base and not child.is_symlink():
                remove_tree(child)
        except OSError:
            pass


def clone(canonical: str, ctx=None, shallow: bool = False, root: Path = REPOS_DIR,
          runner: Callable = run_cmd, size_get: Callable[[str], dict] = _api_json, git: Optional[str] = None) -> Path:
    """Clone into a fresh folder under root and return it. The caller deletes it (remove_tree). On any failure the
    folder is gone before the error is raised."""
    from tools.binpath import which
    git = git or which("git")
    if not git:
        raise RepoError("git is not installed. Install Git (winget install --id Git.Git --exact) and try again.")
    size_known = check_size(canonical, size_get) is not None
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    empty = root / "_empty"
    empty.mkdir(exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix="r-", dir=root))
    if ctx:
        ctx.log(f"Cloning {canonical}" + (" (latest commit only: older history is not scanned)" if shallow else "") + " from github.com")
    if ctx and not size_known:
        ctx.log("Repository size could not be checked (GitHub did not answer); the clone is stopped above "
                f"{MAX_KB // 1024} MB.")
    cmd, env = clone_command(git, canonical, str(dest), str(empty), shallow)
    last = [0.0]

    def too_big() -> bool:      # the pre-check can be wrong or skipped, so the folder is watched while git runs
        if time.time() - last[0] < 2:
            return False
        last[0] = time.time()
        return dir_over(dest)
    try:
        r = runner(cmd, ctx, timeout=CLONE_TIMEOUT, env=env, watch=too_big)
    except WatchStopped:
        remove_tree(dest)
        raise RepoError(f"The repository is larger than {MAX_KB // 1024} MB; cloning was stopped.")
    except subprocess.TimeoutExpired:
        remove_tree(dest)
        raise RepoError(f"Cloning took longer than {CLONE_TIMEOUT // 60} minutes and was stopped.")
    except BaseException:       # includes a cancel: never leave the folder behind
        remove_tree(dest)
        raise
    if r.returncode != 0:
        remove_tree(dest)
        lines = (r.stderr or "").strip().splitlines()
        raise RepoError("git could not clone the repository" + (f": {lines[-1][:200]}" if lines else "."))
    return dest
