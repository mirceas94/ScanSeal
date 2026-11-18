"""
Authorization gate and target validation
========================================

Every scan passes through check_scan_allowed() before any tool starts:
- web targets must be plain http(s) URLs with a sane hostname (no option-injection
  such as a host starting with '-', no whitespace/control characters, no credentials);
- source paths must be existing directories (made absolute, so they can never look
  like a command-line option);
- active scanning (nmap, ZAP active scan) of a non-loopback host needs the user's
  explicit confirmation that they own or may test it, and must be inside the scope
  allowlist when one is given. Loopback targets and the passive Quick profile need
  no confirmation.
"""

import ipaddress
import os
import re
import socket
from typing import Tuple
from urllib.parse import urlparse

_HOST_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")


class AuthorizationError(ValueError):
    """Scan refused: bad target or missing authorization."""


def validate_http_target(url: str) -> Tuple[str, str]:
    """Return (clean_url, hostname) or raise AuthorizationError."""
    url = (url or "").strip()
    if not url or any(c.isspace() or ord(c) < 32 for c in url):
        raise AuthorizationError("Target URL is empty or contains whitespace/control characters.")
    try:
        p = urlparse(url)
        port = p.port  # raises ValueError on a bad port
    except ValueError:
        raise AuthorizationError(f"Invalid target URL: {url!r}")
    if p.scheme not in ("http", "https"):
        raise AuthorizationError("Only http:// and https:// targets are allowed.")
    if p.username or p.password:
        raise AuthorizationError("Credentials inside the target URL are not allowed.")
    host = (p.hostname or "").lower()
    if not host or host.startswith("-"):
        raise AuthorizationError("Target URL has no valid hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_RE.match(host):
            raise AuthorizationError(f"Invalid hostname: {host!r}")
    if port is not None and not (0 < port < 65536):
        raise AuthorizationError("Invalid port.")
    return url, host


def validate_source_path(path: str) -> str:
    """Return the absolute path of an existing directory or raise AuthorizationError."""
    path = (path or "").strip()
    if not path or "\x00" in path:
        raise AuthorizationError("Source path is empty or invalid.")
    full = os.path.abspath(path)  # always absolute, so never parsed as an option
    if not os.path.isdir(full):
        raise AuthorizationError(f"Source path is not a directory: {path}")
    return full


def is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        pass
    try:    # the short forms the OS (and the browser) accept: 127.1, 0x7f.1, 2130706433
        return ipaddress.ip_address(socket.inet_ntoa(socket.inet_aton(host))).is_loopback
    except (OSError, ValueError):
        return False


def in_scope(host: str, scope) -> bool:
    """scope entries: 'example.com' (exact) or '*.example.com' (subdomains)."""
    for entry in scope:
        entry = entry.strip().lower()
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        elif host == entry:
            return True
    return False


def validate_api_inputs(config, target_host: str) -> None:
    """OpenAPI / GraphQL inputs make ZAP request every endpoint they list, so they get the same checks as the
    target: URLs must be http(s) on the target host (or inside the scope allowlist), files must be real files.
    ZAP is also told to send everything to the target URL, whatever host the spec's `servers` names."""
    def same_host(url, what):
        _, host = validate_http_target(url)
        if host != target_host and not (config.scope and in_scope(host, config.scope)):
            raise AuthorizationError(f"The {what} is on {host}, not on the scan target {target_host}.")

    spec = (config.api_spec or "").strip()
    if spec:
        if spec.lower().startswith(("http://", "https://")):
            same_host(spec, "API definition URL")
        else:
            full = os.path.abspath(spec)
            if "\x00" in spec or not os.path.isfile(full):
                raise AuthorizationError(f"API definition file not found: {spec}")
            if not full.lower().endswith((".json", ".yaml", ".yml")):
                raise AuthorizationError("API definition must be a .json, .yaml or .yml file.")
            config.api_spec = full
    if (config.graphql_url or "").strip():
        same_host(config.graphql_url.strip(), "GraphQL endpoint")


_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


def validate_auth(config, target_host: str) -> None:
    """Authenticated ZAP scan settings: the header must be one clean 'Name: value' line, the login form must be
    on the target host, and a login form needs a logged-in indicator (otherwise a failed login would look like a
    clean authenticated scan)."""
    a = getattr(config, "auth", None)
    if not a or not a.enabled:
        return
    if a.header:
        name, sep, value = a.header.partition(":")
        if not sep or not _HEADER_NAME.match(name.strip()) or not value.strip() \
                or any(c in a.header for c in "\r\n\x00"):
            raise AuthorizationError("Auth header must be one line in the form 'Name: value'.")
    if a.login_url:
        _, host = validate_http_target(a.login_url)
        if host != target_host and not (config.scope and in_scope(host, config.scope)):
            raise AuthorizationError(f"The login URL is on {host}, not on the scan target {target_host}.")
        if not a.username or not a.password:
            raise AuthorizationError("A login form needs a username and a password.")
        if not a.logged_in_regex:
            raise AuthorizationError("A login form needs a logged-in indicator (text only shown when logged in).")
        for f in (a.username_field, a.password_field):
            if not _HEADER_NAME.match(f or ""):
                raise AuthorizationError(f"Invalid login form field name: {f!r}")
    if a.check_url:
        _, host = validate_http_target(a.check_url)
        if host != target_host and not (config.scope and in_scope(host, config.scope)):
            raise AuthorizationError(f"The login check URL is on {host}, not on the scan target {target_host}.")
    for rx in (a.logged_in_regex, a.logout_regex, a.logged_out_regex):
        try:
            re.compile(rx or "")
        except re.error as e:
            raise AuthorizationError(f"Invalid regular expression {rx!r}: {e}")


def is_active(config) -> bool:
    """Does this config run active probing (port scan / active web attacks)?"""
    from tools.registry import BY_NAME
    s = config.settings
    # an attack tool switched on by hand counts too, even in the passive Quick profile
    explicit = any(on and BY_NAME[n].active for n, on in getattr(config, "tools", {}).items())
    return bool(s["nmap"]) or s["zap_depth"] != "shallow" or explicit


def check_scan_allowed(config) -> None:
    """Raise AuthorizationError unless the scan may run. Called by the orchestrator and the UI.
    Side effect: config.source_path is replaced by its validated absolute path."""
    repo = getattr(config, "repo_url", "")
    if not config.target_url and not config.source_path and not repo:
        raise AuthorizationError("Nothing to scan: give a web target, a source folder or a repository URL.")
    if repo:
        from scanners.repo import RepoError, parse_repo_url
        from tools.binpath import which
        if config.source_path:
            raise AuthorizationError("Give a source folder or a repository URL, not both.")
        try:
            config.repo_url = parse_repo_url(repo)      # only this rebuilt address ever reaches git
        except RepoError as e:
            raise AuthorizationError(str(e))
        if not which("git"):
            raise AuthorizationError("git is not installed. Install Git (winget install --id Git.Git --exact) to scan a repository.")
    if config.source_path:
        config.source_path = validate_source_path(config.source_path)  # tools get the absolute path
    if not config.target_url:
        if getattr(config, "api_spec", "") or getattr(config, "graphql_url", "") \
                or getattr(getattr(config, "auth", None), "enabled", False):
            raise AuthorizationError("An API definition, GraphQL endpoint or login needs a web target URL.")
        return  # source-only scans touch no remote system
    _, host = validate_http_target(config.target_url)
    if config.scope and not in_scope(host, config.scope):
        raise AuthorizationError(f"{host} is outside the allowed scope: {', '.join(config.scope)}")
    validate_api_inputs(config, host)
    validate_auth(config, host)
    web_phases = config.phase_enabled("network") or config.phase_enabled("dast")
    if web_phases and is_active(config) and not is_loopback(host) and not config.authorized:
        raise AuthorizationError(
            f"The {config.profile} profile actively probes {host}. Confirm you own it or have "
            "written permission to test it, or use the Quick profile (passive only).")
