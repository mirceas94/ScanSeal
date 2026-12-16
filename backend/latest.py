"""
Latest released version of each installed tool (plan 9.4). Runs only when the user asks: it is the one feature that contacts
the internet on its own. It reads public release data from api.github.com and pypi.org only, sends nothing about the
user or the machine (just the tool's public repository or package name), and never upgrades anything.
"""

import json
import re
import subprocess
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from typing import Callable, Dict, List, Optional, Tuple

from backend import APP_REPO, APP_VERSION, tls
from tools.binpath import which
from tools.registry import BY_NAME, DOWNLOADS, health_check

GITHUB: Dict[str, str] = {
    "trivy": "aquasecurity/trivy", "gitleaks": "gitleaks/gitleaks", "nuclei": "projectdiscovery/nuclei",
    "grype": "anchore/grype", "syft": "anchore/syft", "ffuf": "ffuf/ffuf", "feroxbuster": "epi052/feroxbuster",
    "httpx": "projectdiscovery/httpx", "hadolint": "hadolint/hadolint", "shellcheck": "koalaman/shellcheck",
    "trufflehog": "trufflesecurity/trufflehog",
    "dalfox": "hahwul/dalfox", "osv-scanner": "google/osv-scanner", "katana": "projectdiscovery/katana", "zap": "zaproxy/zaproxy",
}
MAX_BYTES = 20_000_000
_NUM = re.compile(r"\d+(?:\.\d+)+")


_PLAIN_PKG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def source_url(name: str) -> Optional[str]:
    """The one public URL asked for this tool, or None when it has no release feed we know."""
    if name in GITHUB:
        return f"https://api.github.com/repos/{GITHUB[name]}/releases/latest"
    spec = BY_NAME.get(name)
    if not (spec and spec.pip):
        return None
    if not spec.pip_pin:
        return f"https://pypi.org/pypi/{spec.pip}/json"
    # A plain package name in pip_pin (e.g. cisco-ai-mcp-scanner) is a PyPI name alias, not a version/URL pin
    if _PLAIN_PKG.fullmatch(spec.pip_pin):
        return f"https://pypi.org/pypi/{spec.pip_pin}/json"
    return None


def fetch(url: str) -> bytes:
    if not url.startswith(("https://api.github.com/", "https://pypi.org/")):
        raise ValueError("refused")
    req = urllib.request.Request(url, headers={"User-Agent": "scanseal", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=8, context=tls.context()) as r:       # noqa: S310 (host checked above)
        return r.read(MAX_BYTES)


def version_tuple(text: str) -> Optional[Tuple[int, ...]]:
    m = _NUM.search(text or "")
    return tuple(int(x) for x in m.group().split(".")) if m else None


def latest_of(name: str, get: Callable[[str], bytes]) -> Optional[str]:
    url = source_url(name)
    if not url:
        return None
    try:
        data = json.loads(get(url))
        return str(data["info"]["version"] if "info" in data else data["tag_name"])
    except Exception:
        return None


WINGET_NO_UPDATE = 0x8A15002B   # "no applicable update": winget has nothing newer for this package


def winget_has_nothing(winget_id: str) -> bool:
    """True only when winget itself says there is no update for this package. `upgrade` without `--upgrade-all` or
    an install flag only lists, so this changes nothing. Any other answer (no winget, a timeout) says nothing."""
    exe = which("winget")
    if not exe or not re.fullmatch(r"[\w.\-]+", winget_id):
        return False
    try:
        r = subprocess.run([exe, "upgrade", "--id", winget_id, "--exact", "--accept-source-agreements"], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=40, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except Exception:
        return False
    return (r.returncode & 0xFFFFFFFF) == WINGET_NO_UPDATE


def check(get: Optional[Callable[[str], bytes]] = None, winget_nothing: Optional[Callable[[str], bool]] = None) -> List[dict]:
    """One row per installed tool that has a release feed: installed version, latest version, outdated (None = cannot tell).
    A tool the app updates through winget is outdated only when winget agrees: the publisher's release page is often
    ahead of winget's package list, and Update would then do nothing (`winget_nothing` None skips that question)."""
    get = get or fetch
    installed = [t for t in health_check() if t["installed"] and source_url(t["name"])]
    with ThreadPoolExecutor(max_workers=6) as ex:
        latest = list(ex.map(lambda t: latest_of(t["name"], get), installed))
        rows = []
        for t, new in zip(installed, latest):
            a, b = version_tuple(t["version"]), version_tuple(new or "")
            rows.append({"name": t["name"], "installed": t["version"], "latest": new, "outdated": None if not a or not b else b > a})
            if t["name"] in DOWNLOADS:      # the app can install the version it ships; Update is offered only when that is newer
                p = version_tuple(DOWNLOADS[t["name"]].url.split("/releases/download/", 1)[-1].split("/", 1)[0])
                rows[-1]["pinned"] = ".".join(map(str, p)) if p else None
                rows[-1]["pinned_newer"] = bool(a and p and p > a)
        if winget_nothing:
            spec = {t["name"]: BY_NAME[t["name"]] for t in installed if t["name"] in BY_NAME}
            todo = [r for r in rows if r["outdated"] and spec.get(r["name"]) and spec[r["name"]].winget]
            for r, nothing in zip(todo, ex.map(lambda r: winget_nothing(spec[r["name"]].winget), todo)):
                if nothing:
                    r["outdated"] = False
    return rows


def app_release_url() -> str:
    return f"https://api.github.com/repos/{APP_REPO}/releases/latest"


def check_app(current: str = APP_VERSION, get: Optional[Callable[[str], bytes]] = None) -> dict:
    """Checks the app's own fixed GitHub Releases feed. Runs only on an explicit user click (POST /api/app/latest)."""
    get = get or fetch
    fallback_page = f"https://github.com/{APP_REPO}/releases"
    base = {"current": current, "latest": None, "outdated": None, "release_url": fallback_page, "published_at": None, "error": None}
    try:
        raw = get(app_release_url())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {**base, "outdated": False, "error": "No published GitHub releases yet."}
        return {**base, "error": f"GitHub returned HTTP {e.code}."}
    except Exception:
        return {**base, "error": "Could not reach GitHub Releases."}
    try:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("not an object")
        tag = str(data.get("tag_name") or "").strip() or None
        html_url = str(data.get("html_url") or "")
        safe_url = html_url if html_url.startswith(f"https://github.com/{APP_REPO}/") else fallback_page
        published = str(data.get("published_at") or "").strip() or None
    except Exception:
        return {**base, "error": "GitHub returned an unexpected response."}
    a, b = version_tuple(current), version_tuple(tag or "")
    outdated = None if not a or not b else b > a
    return {"current": current, "latest": tag, "outdated": outdated, "release_url": safe_url, "published_at": published, "error": None}
