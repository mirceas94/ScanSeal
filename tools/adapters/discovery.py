"""Shared by the content-discovery adapters (ffuf, feroxbuster): one wordlist and one way to turn a
discovered URL into a Finding, so both tools produce identical titles and merge into one finding."""

import os
import re
from urllib.parse import urlsplit

from scanners.data_types import Severity
from tools.adapters.base import ToolAdapter

WORDLIST = os.path.join(os.path.dirname(__file__), "..", "wordlists", "common.txt")
HIT_CODES = (200, 204, 301, 302, 307, 401, 403)


def wordlist_for(workdir: str, logout_regex: str = "") -> str:
    """Return WORDLIST, or a filtered temp copy in workdir excluding paths that match logout_regex."""
    if not logout_regex:
        return WORDLIST
    try:
        rx = re.compile(logout_regex)
    except re.error:
        return WORDLIST
    out_path = os.path.join(workdir, "wordlist.txt")
    with open(WORDLIST, encoding="utf-8") as src, open(out_path, "w", encoding="utf-8") as dst:
        for line in src:
            word = line.strip()
            if not word or rx.search("/" + word.lstrip("/")):
                continue
            dst.write(word + "\n")
    return out_path

_SENSITIVE = re.compile(
    r"(^|/)(\.git|\.svn|\.hg|\.env[^/]*|\.htpasswd|\.htaccess|\.aws|\.ssh|\.npmrc|\.ds_store|id_rsa[^/]*|wp-config[^/]*"
    r"|web\.config|application\.properties|phpinfo\.php|server-(status|info)|(access|error|debug)\.log"
    r"|actuator/(env|heapdump)|config\.(php|json|ya?ml)|[^/]*\.(sql|bak|zip|tar\.gz|old))$"
    r"|(^|/)(backup|dump|db)(\.[^/]*)?$", re.I)
_ADMIN = re.compile(r"(^|/)(admin|administrator|phpmyadmin|adminer|console|manager|wp-admin|actuator)$", re.I)


def classify(url: str, status: int):
    """(title, severity, cwe list, remediation) for one discovered URL."""
    path = urlsplit(url).path.rstrip("/") or "/"
    ok = 200 <= status < 300
    if ok and _SENSITIVE.search(path):
        return (f"Sensitive file exposed: {path}", Severity.MEDIUM, [538],
                "Remove the file from the web root or deny access to it in the web server configuration.")
    if ok and _ADMIN.search(path):
        return (f"Administrative interface exposed: {path}", Severity.LOW, [284],
                "Restrict the interface to trusted networks or require strong authentication.")
    return (f"Discovered path: {path}", Severity.INFO, [], "")


class DiscoveryAdapter(ToolAdapter):
    """Common parts: wordlist, request limits per profile, hit -> Finding."""
    ok_codes = (0,)

    @property
    def timeout(self):
        return 1800 if getattr(self.config, "profile", "standard") == "deep" else 600

    @property
    def deep(self) -> bool:
        return getattr(self.config, "profile", "standard") == "deep"

    def hit(self, url: str, status: int, length: int):
        title, sev, cwe, fix = classify(url, status)
        return self.finding(title, sev, url=url, cwe=cwe, remediation=fix,
                            description=f"{title} (HTTP {status}, {length} bytes).",
                            evidence=f"HTTP {status}, {length} bytes", rule_id=f"{self.name}.content-discovery")
