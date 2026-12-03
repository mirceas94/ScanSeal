"""
Serves the built UI (ui/dist) from the local API, same origin, and hands the API token to the desktop window.

The token is never put in a URL. The launcher opens `/?launch=<nonce>`; the first request that carries that
one-time nonce gets index.html with a small script that stores the token for this window, and the nonce is
spent. Any later request (another local program, a reload with the old URL) gets the plain page and no token.
Static files are public (they hold no data); everything under /api still needs the bearer token.
"""

import base64
import hashlib
import hmac
import json
import os
import threading
from html.parser import HTMLParser
from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, Response

# Vite emits module scripts from /assets and self-hosted fonts; the one inline script is allowed by its hash.
_CSP = ("default-src 'self'; script-src 'self' {script}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
        "font-src 'self' data:; connect-src 'self' ws://127.0.0.1:* ws://localhost:*; object-src 'none'; "
        "base-uri 'none'; frame-ancestors 'none'")


class LaunchNonce:
    """A one-time secret: `spend` is true once, for the right value."""

    def __init__(self, value: Optional[str]):
        self._value = value
        self._lock = threading.Lock()

    def spend(self, candidate: str) -> bool:
        with self._lock:
            if self._value is None or not hmac.compare_digest(candidate.encode(), self._value.encode()):
                return False
            self._value = None
            return True


def _hash(script: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(script.encode()).digest()).decode() + "'"


def _token_script(token: str) -> str:
    t = json.dumps(token)
    return f"window.__SA_TOKEN__={t};try{{sessionStorage.setItem('sa-token',{t})}}catch(e){{}}"


class _InlineScriptCollector(HTMLParser):
    """Collect the bodies of inline <script> elements (those without a src attribute)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self._in_inline = False
        self._buf: List[str] = []
        self.scripts: List[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() == "script" and not any(k.lower() == "src" for k, _ in attrs):
            self._in_inline = True
            self._buf = []

    def handle_data(self, data: str) -> None:
        if self._in_inline:
            self._buf.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._in_inline and tag.lower() == "script":
            body = "".join(self._buf)
            if body.strip():
                self.scripts.append(body)
            self._in_inline = False
            self._buf = []


def _inline_scripts(page: str) -> List[str]:
    parser = _InlineScriptCollector()
    parser.feed(page)
    return parser.scripts


def add_ui(app: FastAPI, ui_dir: Path, token: str, nonce: Optional[str]) -> None:
    root = ui_dir.resolve()
    root_real = os.path.realpath(str(root))
    root_prefix = root_real + os.sep
    index = root / "index.html"
    index_real = os.path.realpath(str(index))
    if not index.is_file():
        raise FileNotFoundError(f"{index} not found: build the UI first (npm --prefix ui run build).")
    launch = LaunchNonce(nonce)
    # inline scripts that ship in index.html (the theme init runs before first paint) are allowed by their hash too
    page = index.read_text(encoding="utf-8")
    inline = [_hash(m) for m in _inline_scripts(page)]

    @app.get("/{path:path}", include_in_schema=False)
    def ui(path: str, request: Request):
        if path == "api" or path.startswith("api/"):
            raise HTTPException(404, "Unknown API route.")
        # this route needs no token, so only plain relative names may reach the disk: a UNC path (\\host\share) would
        # make Windows log in to another computer, and a drive or ".." path would probe files outside the UI folder
        parts = path.split("/")
        if "\\" not in path and ":" not in path and all(p not in ("", ".", "..") for p in parts):
            candidate = os.path.realpath(os.path.join(root_real, *parts))
            if candidate.startswith(root_prefix) and candidate != index_real and os.path.isfile(candidate):
                return FileResponse(candidate)
        html = page            # read once at startup: the CSP hashes above were computed from it
        script = ""
        if launch.spend(request.query_params.get("launch", "")):
            script = _token_script(token)
            html = html.replace("<head>", f"<head><script>{script}</script>", 1)
        csp = _CSP.format(script=" ".join(inline + ([_hash(script)] if script else [])))
        return Response(html, media_type="text/html; charset=utf-8",
                        headers={"Content-Security-Policy": csp, "Cache-Control": "no-store"})
