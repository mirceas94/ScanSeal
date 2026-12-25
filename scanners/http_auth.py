"""Origin-scoped HTTP helpers for built-in scanners.

Sends AuthConfig.header only to the target's exact origin (scheme, host, port).
If a redirect crosses to another origin, the auth header is stripped so credentials
are never leaked to third-party hosts.
"""

import re
from typing import Dict, Optional, Tuple
from urllib.parse import urljoin, urlsplit

import requests

from scanners.redact import scrub


def _origin(url: str) -> Tuple[str, str, int]:
    p = urlsplit(url)
    scheme = (p.scheme or "").lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def auth_header_pair(auth) -> Optional[Tuple[str, str]]:
    """Parse AuthConfig.header ('Name: value') into (name, value), or None."""
    raw = (getattr(auth, "header", "") or "").strip() if auth is not None else ""
    if ":" not in raw:
        return None
    name, value = raw.split(":", 1)
    name, value = name.strip(), value.strip()
    return (name, value) if name and value else None


def auth_headers(auth) -> Dict[str, str]:
    pair = auth_header_pair(auth)
    return {pair[0]: pair[1]} if pair else {}


_REDIRECT_CODES = (301, 302, 303, 307, 308)
_LOGIN_PATH_RE = re.compile(r"(?i)/(login|signin|sign-in|auth|sso|oauth|session/new)(\b|/|\?|$)")


def _is_login_redirect(location: str, auth) -> bool:
    path = urlsplit(location).path or ""
    if not path:
        return False
    candidates = [path]
    if not path.startswith("/"):
        candidates.append("/" + path)
    custom = (getattr(auth, "logged_out_regex", "") or "").strip() if auth is not None else ""
    if custom:
        try:
            if any(re.search(custom, p) for p in candidates):
                return True
        except re.error:
            pass
    return any(_LOGIN_PATH_RE.search(p) for p in candidates)


def preflight_auth_check(url: str, auth, timeout: float = 10) -> Optional[dict]:
    """Probe `url` once with the configured auth header to catch expired or invalid credentials.

    Returns {"ok", "status_code", "reason"} or None when no header is configured or the
    request itself fails (scanners handle network errors).
    """
    if not auth_header_pair(auth):
        return None
    sec_fn = getattr(auth, "secrets", None)
    secrets = tuple(s for s in sec_fn() if s) if callable(sec_fn) else ()
    try:
        resp = requests.get(url, headers=auth_headers(auth), timeout=timeout, allow_redirects=False)
    except requests.RequestException:
        return None
    status = resp.status_code
    if status in (401, 403):
        reason = (f"Target returned HTTP {status} with the configured auth header — "
                  "token or session may be expired or invalid.")
        return {"ok": False, "status_code": status, "reason": scrub(reason, secrets)}
    if status in _REDIRECT_CODES:
        location = resp.headers.get("Location") or ""
        if location and _is_login_redirect(str(location), auth):
            reason = (f"Target redirected ({status}) to a login URL with the configured auth header — "
                      "session or token may be expired.")
            return {"ok": False, "status_code": status, "reason": scrub(reason, secrets)}
    return {"ok": True, "status_code": status, "reason": ""}


def origin_scoped_get(url: str, auth=None, timeout: float = 10, max_redirects: int = 5) -> requests.Response:
    """GET `url`, sending `auth.header` only while on the initial URL's exact origin.

    Follows up to `max_redirects` HTTP redirects manually using `requests.get(..., allow_redirects=False)`.
    Once a redirect leaves the initial origin, the auth header is permanently dropped for the rest of
    the chain. Non-http(s) redirect schemes are never followed.
    """
    hdrs = auth_headers(auth)
    if not hdrs:
        return requests.get(url, timeout=timeout)

    target_origin = _origin(url)
    current = url
    still_same_origin = True
    for _ in range(max_redirects + 1):
        req_headers = hdrs if (still_same_origin and _origin(current) == target_origin) else {}
        resp = requests.get(current, headers=req_headers, timeout=timeout, allow_redirects=False)
        loc = resp.headers.get("Location") if resp.status_code in _REDIRECT_CODES else None
        if loc:
            next_url = urljoin(current, loc)
            if urlsplit(next_url).scheme.lower() not in ("http", "https"):
                return resp
            if _origin(next_url) != target_origin:
                still_same_origin = False
            current = next_url
            continue
        return resp
    return resp
