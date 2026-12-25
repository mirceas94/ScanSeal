"""Katana: crawler. It finds no vulnerabilities itself: the pages and parameters it finds go to the tools that run after it
(Dalfox, SQLMap, Nuclei; see tools/adapters/crawl.py), so they test more than the start URL.
Active (it requests every page it reaches): off in the Quick profile, covered by the authorization gate like the other web tools.
Safety limits: same host only (Katana `-fs fqdn`, checked again here against the target and the scope list), a depth and
crawl-time limit, a rate limit, and a cap on the number of URLs kept. Runs without the scan's login (only ZAP uses it)."""

import json
import os
import re
from urllib.parse import urlsplit, urlunsplit

from scanners.auth_gate import in_scope
from tools.adapters import register, ToolAdapter

_STATIC = ("png,jpg,jpeg,gif,svg,ico,webp,bmp,css,woff,woff2,ttf,eot,otf,mp3,mp4,avi,mov,webm,pdf,zip,gz,tar,7z,exe,map")
_LIMITS = {"deep": (3, 300, 300), "standard": (2, 100, 120)}      # depth, URL cap, crawl seconds


def keep_urls(urls, target: str, scope, cap: int) -> list:
    """Same host as the target (or in the scope list), http(s) only, no fragment, one URL per path and set of
    parameter names (the values differ, the test would not), at most `cap`."""
    host = (urlsplit(target).hostname or "").lower()
    seen, out = set(), []
    for u in urls:
        p = urlsplit(u.strip())
        h = (p.hostname or "").lower()
        if p.scheme not in ("http", "https") or not h or not (h == host or (scope and in_scope(h, scope))):
            continue
        names = tuple(sorted({kv.split("=", 1)[0] for kv in p.query.split("&") if kv}))
        key = (p.scheme, p.netloc.lower(), p.path, names)
        if key in seen:
            continue
        seen.add(key)
        out.append(urlunsplit((p.scheme, p.netloc, p.path, p.query, "")))
        if len(out) >= cap:
            break
    return out


@register
class KatanaAdapter(ToolAdapter):
    name = "katana"
    ok_codes = (0,)
    uses_header_auth = True

    @property
    def limits(self):
        return _LIMITS["deep" if getattr(self.config, "profile", "standard") == "deep" else "standard"]

    @property
    def timeout(self):
        return self.limits[2] + 60

    def build_cmd(self, exe, target, workdir):
        depth, _, _ = self.limits
        budget = max(30, self.effective_timeout() - 60)
        self._target = target
        self._out = os.path.join(workdir, "katana.jsonl")
        cmd = [exe, "-u", target, "-jsonl", "-o", self._out, "-silent", "-nc", "-duc", "-fs", "fqdn",
               "-d", str(depth), "-c", "5", "-rl", "50", "-timeout", "5", "-retry", "0", "-ct", f"{budget}s", "-ef", _STATIC]
        header = self._auth_header()
        if header:
            hdr_path = os.path.join(workdir, "katana-headers.txt")
            with open(hdr_path, "w", encoding="utf-8") as fh:
                fh.write(header + "\n")
            cmd += ["-H", hdr_path, "-dr"]
            logout_rx = self._auth_logout_regex()
            if logout_rx:
                cmd += ["-cos", logout_rx]
        return cmd

    def parse(self, result, workdir):
        found = []
        if os.path.exists(self._out):
            with open(self._out, encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line.startswith("{"):
                        try:
                            line = (json.loads(line).get("request") or {}).get("endpoint") or ""
                        except ValueError:
                            continue
                    if line:
                        found.append(line)
        urls = keep_urls(found, self._target, getattr(self.config, "scope", None), self.limits[1])
        logout_rx = self._auth_logout_regex() if self._auth_header() else ""
        if logout_rx:
            try:
                rx = re.compile(logout_rx)
                urls = [u for u in urls if not rx.search(u)]
            except re.error:
                pass
        if self.config is not None:
            self.config.crawled = urls
        param_urls = sum(1 for u in urls if "?" in u)
        if self.ctx and hasattr(self.ctx, "log"):
            self.ctx.log(
                f"Crawled {len(urls)} unique in-scope URL(s) ({param_urls} with query parameters) for downstream web scanners",
                tool="katana",
            )
        self._progress(100, f"Katana: {len(urls)} URLs for Dalfox, SQLMap and Nuclei")
        return []
