"""
OWASP ZAP Integration Module
============================

DAST via the ZAP JSON API over plain `requests` (no extra package needed;
the old `zap2-proxy` dependency does not exist on PyPI).

ZAP is started as a daemon on demand, on localhost only, with a random API key
(see ZAPClient.start_daemon), and stopped when the app exits. Override with env vars: ZAP_PORT, ZAP_API_KEY, ZAP_HOME, JAVA_HOME.
"""

import asyncio
import atexit
import logging
import os
import secrets
import socket
import shutil
import subprocess
import time
from dataclasses import dataclass
import re
from typing import List
from urllib.parse import urlencode, urlsplit, urlunsplit

import requests

from scanners.data_types import Finding, Severity
from scanners.events import ScanCancelled

ZAP_DEFAULT_PORT = int(os.environ.get("ZAP_PORT", "8080"))
ZAP_API_URL = f"http://127.0.0.1:{ZAP_DEFAULT_PORT}"
from tools.registry import ZAP_DEFAULT_DIR as ZAP_BIN_PATH   # ZAP_HOME, else the platform default
ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "")

_RISK = {"High": Severity.HIGH, "Medium": Severity.MEDIUM, "Low": Severity.LOW,
         "Informational": Severity.INFO}


@dataclass
class ZAPFinding:
    """ZAP alert wrapper."""
    name: str
    risk: str
    confidence: str
    description: str
    url: str
    param: str
    attack: str
    evidence: str
    cwe_id: str
    reference: str
    solution: str

    def to_finding(self, tool_source: str = "OWASP_ZAP") -> Finding:
        return Finding(
            id="",
            type=self.name,
            severity=_RISK.get(self.risk, Severity.INFO),
            owasp_category="",
            location=self.url + (f" (param: {self.param})" if self.param else ""),
            description=self.description,
            tool_source=[tool_source],
            evidence=self.evidence or self.attack or "",
            remediation=self.solution,
            references=[r for r in self.reference.split() if r.startswith("http")],
            cve_ids=[],
            cwe_ids=[f"CWE-{self.cwe_id}"] if self.cwe_id.isdigit() and int(self.cwe_id) > 0 else [],
        )


_BROWSERS = (("firefox-headless", [r"%ProgramFiles%\Mozilla Firefox\firefox.exe", r"%ProgramFiles(x86)%\Mozilla Firefox\firefox.exe"]),
             ("chrome-headless", [r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
                                  r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
                                  r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"]))
_POSIX_BROWSERS = (("firefox-headless", ("firefox",)), ("chrome-headless", ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser")))


def headless_browser() -> str:
    """ZAP browser id for the AJAX spider, or "" when neither Firefox nor Chrome is installed."""
    for bid, paths in _BROWSERS:
        if any(os.path.isfile(os.path.expandvars(p)) for p in paths):
            return bid
    for bid, names in _POSIX_BROWSERS:
        if os.name != "nt" and any(shutil.which(n) for n in names):
            return bid
    return ""


_DAEMON: dict = {}          # the ZAP this process started: proc, url, key
_SHUTDOWN_REGISTERED = False


def _port_busy(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), 0.5).close()
        return True
    except OSError:
        return False


def _free_port() -> int:
    with socket.socket() as sk:
        sk.bind(("127.0.0.1", 0))
        return sk.getsockname()[1]


def shutdown_daemon() -> None:
    """Stop the ZAP this process started (no-op otherwise). Called at exit."""
    proc = _DAEMON.get("proc")
    if proc is None or proc.poll() is not None:
        return
    try:
        requests.get(f"{_DAEMON['url']}/JSON/core/action/shutdown/", params={"apikey": _DAEMON["key"]}, timeout=10)
        proc.wait(20)
    except Exception:
        pass
    if proc.poll() is None:
        proc.kill()
    _DAEMON.clear()


def _register_shutdown() -> None:
    global _SHUTDOWN_REGISTERED
    if not _SHUTDOWN_REGISTERED:
        atexit.register(shutdown_daemon)
        _SHUTDOWN_REGISTERED = True


NEW_SESSION_WAIT = 120  # seconds; tests set it to 0


class ZAPClient:
    """Minimal ZAP JSON API client."""

    def __init__(self, url: str = ZAP_API_URL, api_key: str = ZAP_API_KEY, ctx=None):
        self.url = url.rstrip("/")
        self.api_key = api_key
        self.ctx = ctx  # ScanContext or None; used only as a cancel checkpoint here

    def _get(self, path: str, timeout: int = 30, **params) -> dict:
        if self.api_key:
            params["apikey"] = self.api_key
        for attempt in range(3):
            try:
                r = requests.get(f"{self.url}/JSON/{path}", params=params, timeout=timeout)
                break
            except requests.exceptions.ConnectionError:
                if attempt == 2:
                    raise
                if self.ctx:
                    self.ctx.cancel.raise_if_cancelled()
                time.sleep(1)
        if r.status_code >= 400:  # raise without the default message: its URL holds the api key
            raise RuntimeError(f"ZAP API {path} failed with HTTP {r.status_code}")
        return r.json()

    def _post(self, path: str, timeout: int = 60, **params) -> dict:
        """For calls that carry secrets: a form body, so the values never land in a URL or an access log."""
        if self.api_key:
            params["apikey"] = self.api_key
        r = requests.post(f"{self.url}/JSON/{path}", data=params, timeout=timeout)
        if r.status_code >= 400:  # raise without the default message: it would echo the request
            raise RuntimeError(f"ZAP API {path} failed with HTTP {r.status_code}")
        return r.json()

    def is_running(self) -> bool:
        try:
            self._get("core/view/version/", timeout=5)
            return True
        except Exception:
            return False

    def start_daemon(self, wait_seconds: int = 90) -> bool:
        """Start ZAP as a daemon if needed; poll until the API answers. Sets self.error when it cannot.

        With ZAP_API_KEY set, the user runs ZAP: it is used at ZAP_PORT as it is. Otherwise this app starts its own
        ZAP with a random API key (a keyless API on loopback can be driven by any web page in the browser), on
        ZAP_PORT if free, else on any free port, and stops it when the app exits (shutdown_daemon)."""
        self.error = ""
        if ZAP_API_KEY:
            if self.is_running():
                return True
        else:
            d = _DAEMON
            if d.get("proc") is not None and d["proc"].poll() is None:
                self.url, self.api_key = d["url"], d["key"]
                if self.is_running():
                    return True

        from tools.registry import find_java
        java_exe = find_java() or ""
        jars = [f for f in os.listdir(ZAP_BIN_PATH) if f.startswith("zap-") and f.endswith(".jar")]             if os.path.isdir(ZAP_BIN_PATH) else []
        if not java_exe or not jars:
            logging.error("Java 17 or newer or ZAP jar (%s) not found", ZAP_BIN_PATH)
            self.error = "ZAP or Java not found"
            return False

        port = ZAP_DEFAULT_PORT
        if _port_busy(port):
            if ZAP_API_KEY:
                self.error = f"port {port} is used by a program that is not a ZAP with the key in ZAP_API_KEY"
                return False
            port = _free_port()     # e.g. the user's own app on 8080, or a ZAP this app did not start
        key = ZAP_API_KEY or secrets.token_urlsafe(24)
        home = os.path.join(os.path.expanduser("~"), ".scanseal", "zap")
        os.makedirs(home, exist_ok=True)  # ZAP won't create missing parents
        cmd = [java_exe, "-jar", os.path.join(ZAP_BIN_PATH, sorted(jars)[-1]),
               "-daemon", "-port", str(port), "-host", "127.0.0.1",
               # own home dir: ZAP refuses to start if another instance holds the default one
               "-dir", home,
               # the Insights add-on otherwise shuts the whole daemon down on a "high" insight (e.g. many auth
               # failures), killing the scan mid-way; the scan reports problems itself
               "-config", "insights.exitAuto=false",
               # stay strictly local: stop ZAP phoning home or hot-reloading its network add-on mid-scan
               "-config", "start.checkForUpdates=false",
               "-config", "start.checkAddonUpdates=false",
               "-config", "start.installAddonUpdates=false",
               "-config", "start.installScannerRules=false",
               "-config", "callhome.enabled=false",
               "-config", f"api.key={key}",
               # ZAP saves -config values into its home dir; older versions of this app saved disablekey=true there
               "-config", "api.disablekey=false"]
        logging.info("Starting ZAP on port %s", port)     # the command line holds the key: not logged
        proc = subprocess.Popen(cmd, cwd=ZAP_BIN_PATH, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.url, self.api_key = f"http://127.0.0.1:{port}", key
        if not ZAP_API_KEY:
            _DAEMON.update(proc=proc, url=self.url, key=key)
            _register_shutdown()

        deadline = time.time() + wait_seconds
        while time.time() < deadline:
            if self.is_running():
                return True
            if proc.poll() is not None:
                break
            if self.ctx:
                self.ctx.cancel.raise_if_cancelled()
            time.sleep(2)
        logging.error("ZAP did not answer on %s within %ss", self.url, wait_seconds)
        self.error = f"the ZAP daemon did not answer on port {port} within {wait_seconds} s"
        return False

    def _wait(self, kind: str, scan_id: str, deadline: float, on_pct=None) -> bool:
        """Poll spider/ascan status until 100 or deadline; report % and stop ZAP's scan on cancel."""
        try:
            while time.time() < deadline:
                pct = int(self._get(f"{kind}/view/status/", scanId=scan_id)["status"])
                if on_pct:
                    on_pct(pct)  # may raise ScanCancelled
                if pct >= 100:
                    return True
                time.sleep(2)
            return False
        except ScanCancelled:
            try:
                self._get(f"{kind}/action/stop/", scanId=scan_id)
            except Exception:
                pass
            raise

    def spider(self, url: str, deadline: float, on_pct=None) -> bool:
        scan_id = self._get("spider/action/scan/", url=url)["scan"]
        return self._wait("spider", scan_id, deadline, on_pct)

    def passive_scan(self, deadline: float, on_pct=None) -> bool:
        start = None
        while time.time() < deadline:
            left = int(self._get("pscan/view/recordsToScan/")["recordsToScan"])
            start = start or max(left, 1)
            if on_pct:
                on_pct(100 * (start - left) / start)
            if left == 0:
                return True
            time.sleep(2)
        return False

    def ajax_spider(self, url: str, deadline: float, minutes: int, browser: str, on_pct=None) -> bool:
        """Crawl JavaScript-driven pages with a headless browser. No % from ZAP: progress is elapsed / max time."""
        for opt, val in (("setOptionBrowserId", {"String": browser}), ("setOptionMaxDuration", {"Integer": str(minutes)}),
                         ("setOptionNumberOfBrowsers", {"Integer": "1"})):
            self._get(f"ajaxSpider/action/{opt}/", **val)
        self._get("ajaxSpider/action/scan/", url=url, subtreeOnly="true")
        start, limit = time.time(), minutes * 60
        try:
            while time.time() < deadline:
                if self._get("ajaxSpider/view/status/")["status"] != "running":
                    return True
                if on_pct:
                    on_pct(min(99, 100 * (time.time() - start) / limit))  # may raise ScanCancelled
                time.sleep(2)
            self._get("ajaxSpider/action/stop/")
            return False
        except ScanCancelled:
            try:
                self._get("ajaxSpider/action/stop/")
            except Exception:
                pass
            raise

    def active_scan(self, url: str, deadline: float, on_pct=None) -> bool:
        scan_id = self._get("ascan/action/scan/", url=url)["scan"]
        return self._wait("ascan", scan_id, deadline, on_pct)

    def get_alerts(self, base_url: str) -> List[ZAPFinding]:
        alerts = self._get("core/view/alerts/", baseurl=base_url, timeout=120).get("alerts", [])
        return [ZAPFinding(
            name=a.get("alert") or a.get("name", ""), risk=a.get("risk", ""),
            confidence=a.get("confidence", ""), description=a.get("description", ""),
            url=a.get("url", ""), param=a.get("param", ""), attack=a.get("attack", ""),
            evidence=a.get("evidence", ""), cwe_id=str(a.get("cweid", "")),
            reference=a.get("reference", ""), solution=a.get("solution", ""),
        ) for a in alerts]


class ZAPAuthError(Exception):
    """The authenticated scan could not be set up or the login did not work."""


_AUTH_NAME = "scanseal"     # ZAP context, user and replacer rule created for an authenticated scan


def default_logged_out(login_url: str) -> str:
    """A response that redirects to the login page means the session is gone."""
    path = urlsplit(login_url).path or "/login"
    return r"(?i)\blocation:\s*\S*" + re.escape(path)


def redact(findings: List[Finding], secrets) -> List[Finding]:
    """Remove credential values from everything a finding carries (ZAP evidence can echo request headers)."""
    if not secrets:
        return findings
    for f in findings:
        for attr in ("type", "title", "description", "evidence", "location", "remediation", "endpoint"):
            v = getattr(f, attr, None)
            if isinstance(v, str):
                for s in secrets:
                    v = v.replace(s, "[REDACTED]")
                setattr(f, attr, v)
        if f.references:
            f.references = [r for r in f.references if not any(s in r for s in secrets)]
    return findings


class ZAPDASTScanner:
    """Real OWASP ZAP DAST scanner. Never returns mock data (see scan())."""

    def __init__(self, target_url: str, ctx=None, api_spec: str = "", graphql_url: str = "", auth=None):
        self.target_url = target_url
        self.ctx = ctx
        self.api_spec = api_spec          # validated by scanners.auth_gate.validate_api_inputs
        self.graphql_url = graphql_url
        self.auth = auth if auth is not None and auth.enabled else None   # scan_config.AuthConfig, validated by the gate
        self.client = ZAPClient(ctx=ctx)
        self.notes: List[str] = []

    # --- authenticated scans -------------------------------------------------
    def _origin(self) -> str:
        return urlunsplit(urlsplit(self.target_url)[:2] + ("", "", ""))

    def _setup_auth(self) -> None:
        """Header token: a replacer rule that adds the header only to requests for the target origin (so the AJAX
        spider's browser never sends it to a CDN). Login form: a ZAP context + user in forced-user mode.
        Either way the logout URLs are excluded from the spider and the active scan. Undone by _teardown_auth."""
        a, c = self.auth, self.client
        origin_rx = re.escape(self._origin()) + ".*"
        for kind in ("spider", "ascan"):
            c._get(f"{kind}/action/excludeFromScan/", regex=a.logout_regex)
        if a.header:
            try:  # a crashed earlier run can leave our rule (and its token) in ZAP's saved options
                c._get("replacer/action/removeRule/", description=_AUTH_NAME)
            except Exception:
                pass
            name, _, value = a.header.partition(":")
            c._post("replacer/action/addRule/", description=_AUTH_NAME, enabled="true", matchType="REQ_HEADER",
                    matchRegex="false", matchString=name.strip(), replacement=value.strip(), initiators="",
                    url=origin_rx)
            rule = [r for r in c._get("replacer/view/rules/").get("rules", []) if r.get("description") == _AUTH_NAME]
            if not rule or rule[0].get("url") != origin_rx:  # an unscoped rule would send the token to every host
                raise ZAPAuthError("this ZAP version cannot limit the auth header to the target; upgrade ZAP")
        if a.login_url:
            cid = c._get("context/action/newContext/", contextName=_AUTH_NAME)["contextId"]
            c._get("context/action/includeInContext/", contextName=_AUTH_NAME, regex=origin_rx)
            login_data = f"{a.username_field}={{%username%}}&{a.password_field}={{%password%}}"
            c._post("authentication/action/setAuthenticationMethod/", contextId=cid,
                    authMethodName="formBasedAuthentication",
                    authMethodConfigParams=urlencode({"loginUrl": a.login_url, "loginRequestData": login_data}))
            # ZAP gets a logged-OUT indicator: with only a logged-in one it treats every page that lacks it (most
            # pages) as "not logged in" and re-authenticates on each response. The logged-in regex is checked once
            # by _verify_login instead.
            c._post("authentication/action/setLoggedOutIndicator/", contextId=cid,
                    loggedOutIndicatorRegex=a.logged_out_regex or default_logged_out(a.login_url))
            uid = c._get("users/action/newUser/", contextId=cid, name=_AUTH_NAME)["userId"]
            c._post("users/action/setAuthenticationCredentials/", contextId=cid, userId=uid,
                    authCredentialsConfigParams=urlencode({"username": a.username, "password": a.password}))
            c._get("users/action/setUserEnabled/", contextId=cid, userId=uid, enabled="true")
            c._get("forcedUser/action/setForcedUser/", contextId=cid, userId=uid)
            c._get("forcedUser/action/setForcedUserModeEnabled/", boolean="true")
        self._verify_login()

    def _verify_login(self) -> None:
        """Fetch the target through ZAP (forced user / header rule apply) and require the logged-in indicator.
        Without an indicator (header auth only) the login cannot be proven: say so in the status."""
        a = self.auth
        if not a.logged_in_regex:
            self.notes.append("authenticated with a header (not verified: no logged-in indicator given)")
            return
        check = a.check_url or self.target_url
        u = urlsplit(check)
        req = f"GET {check} HTTP/1.1\r\nHost: {u.netloc}\r\n\r\n"
        r = self.client._post("core/action/sendRequest/", request=req, followRedirects="true")
        msgs = r.get("sendRequest") or []
        text = " ".join((m.get("responseHeader", "") + m.get("responseBody", "")) for m in msgs if isinstance(m, dict))
        if not re.search(a.logged_in_regex, text):
            raise ZAPAuthError("login failed: the logged-in indicator was not found after authenticating "
                               "(check the credentials, form field names and indicator)")
        self.notes.append("authenticated (logged-in indicator matched)")

    def _teardown_auth(self) -> None:
        """Remove everything _setup_auth created; runs after ok, error and cancel. Replacer rules are global ZAP
        options (they persist), contexts and exclusions are session state (dropped by the new session)."""
        c = self.client
        for path, kw in (("forcedUser/action/setForcedUserModeEnabled/", {"boolean": "false"}),
                         ("replacer/action/removeRule/", {"description": _AUTH_NAME}),
                         ("context/action/removeContext/", {"contextName": _AUTH_NAME}),
                         ("spider/action/clearExcludedFromScan/", {}),
                         ("ascan/action/clearExcludedFromScan/", {}),
                         ("core/action/newSession/", {"overwrite": "true"})):  # drops request history with tokens
            try:
                c._get(path, **kw)
            except Exception:
                pass  # e.g. no such rule/context because setup failed early

    def _import_apis(self) -> None:
        """Seed the site tree from an OpenAPI definition / GraphQL schema. The OpenAPI import is always pointed
        at the scan target (hostOverride / target), so a spec whose `servers` name another host sends nothing there.
        A failed import is noted in the tool status; the rest of the scan still runs."""
        origin = urlunsplit(urlsplit(self.target_url)[:2] + ("", "", ""))
        if self.api_spec:
            try:
                if self.api_spec.lower().startswith(("http://", "https://")):
                    r = self.client._get("openapi/action/importUrl/", timeout=300, url=self.api_spec, hostOverride=origin)
                else:
                    r = self.client._get("openapi/action/importFile/", timeout=300, file=self.api_spec, target=origin)
                warn = next((v for v in r.values() if isinstance(v, list)), None) if isinstance(r, dict) else None
                self.notes.append("OpenAPI imported" + (f" with {len(warn)} warning(s)" if warn else ""))
            except Exception as e:
                self.notes.append(f"OpenAPI import failed: {str(e)[:200]}")
        if self.graphql_url:
            try:
                self.client._get("graphql/action/importUrl/", timeout=300, endurl=self.graphql_url)
                self.notes.append("GraphQL schema imported")
            except Exception as e:
                self.notes.append(f"GraphQL import failed: {str(e)[:200]}")

    def _stage(self, name: str, lo: float, hi: float):
        """Map a ZAP stage's 0-100 onto [lo, hi] of the DAST phase's progress."""
        if not self.ctx:
            return None
        return lambda pct: self.ctx.progress(lo + (hi - lo) * pct / 100,
                                             f"ZAP {name}: {int(pct)}%", tool="zap")

    def _new_session(self, wait_seconds: float = None) -> None:
        """On a first start ZAP answers its API while it still initializes add-ons, and calls can fail with
        HTTP 500 or a transient connection reset (RemoteDisconnected). Retry until it is ready."""
        end = time.time() + (NEW_SESSION_WAIT if wait_seconds is None else wait_seconds)
        while True:
            try:
                self.client._get("core/action/newSession/", overwrite="true")
                return
            except (RuntimeError, requests.RequestException):
                if time.time() >= end:
                    raise
                if self.ctx:
                    self.ctx.cancel.raise_if_cancelled()
                time.sleep(3)

    def _log(self, message: str) -> None:
        if self.ctx and hasattr(self.ctx, "log"):
            self.ctx.log(message, tool="zap")

    def _scan_sync(self, scan_type: str, timeout_seconds: int, ajax_minutes: int = 0) -> List[Finding]:
        t0 = time.monotonic()
        deadline = time.time() + timeout_seconds
        url = self.target_url
        active = scan_type in ("medium", "full", "deep")
        spider_hi, passive_hi = (30, 40) if active else (70, 95)
        self._log(
            f"ZAP daemon ready; starting {'active + passive' if active else 'passive-only'} scan "
            f"(budget {timeout_seconds}s" + (f", AJAX spider up to {ajax_minutes} min" if ajax_minutes else "") + ")"
        )
        # the daemon is reused across scans: a fresh session drops alerts and site tree from earlier scans,
        # otherwise old alerts come back and the history diff can never show "fixed"
        self._new_session()
        self._log("Created fresh ZAP session")
        if self.auth:
            try:
                self._setup_auth()
                mode = "header auth" if self.auth.header else "form login"
                self._log(f"Configured ZAP authentication ({mode})")
                findings = self._crawl_and_scan(url, deadline, active, spider_hi, passive_hi, ajax_minutes)
            finally:
                self._teardown_auth()
        else:
            findings = self._crawl_and_scan(url, deadline, active, spider_hi, passive_hi, ajax_minutes)
        self._log(f"ZAP finished in {time.monotonic() - t0:.1f}s — {len(findings)} alert(s) collected")
        return findings

    def _crawl_and_scan(self, url, deadline, active, spider_hi, passive_hi, ajax_minutes) -> List[Finding]:
        self._import_apis()
        if self.notes:
            for note in self.notes:
                self._log(note)
        ajax_hi = 5
        browser = headless_browser() if ajax_minutes else ""
        if browser:
            ajax_hi = spider_hi / 2
            self._log(f"Running AJAX spider ({browser}, max {ajax_minutes} min)")
            self.client.ajax_spider(url, deadline, ajax_minutes, browser, self._stage("AJAX spider", 5, ajax_hi))
        elif ajax_minutes:
            self.notes.append("AJAX spider skipped: no Firefox or Chrome found")
            self._log("AJAX spider skipped: no Firefox or Chrome found")
        self._log("Running ZAP traditional spider")
        done = self.client.spider(url, deadline, self._stage("spider", ajax_hi, spider_hi))
        self._log("Waiting for ZAP passive scan rules to finish")
        done &= self.client.passive_scan(deadline, self._stage("passive scan", spider_hi, passive_hi))
        if active:
            self._log("Running ZAP active attack rules")
            done &= self.client.active_scan(url, deadline, self._stage("active scan", passive_hi, 95))
        self.timed_out = not done
        findings = [a.to_finding() for a in self.client.get_alerts(url)]
        return redact(findings, self.auth.secrets()) if self.auth else findings

    def _status(self, status: str, count: int, detail: str = "") -> None:
        """One tool_status event per run, same shape as the Phase 2 adapters (a broken ZAP is never '0 findings')."""
        self.status = {"tool": "zap", "status": status, "findings": count, "detail": detail}
        if status != "ok":
            logging.warning("zap: %s %s", status, detail)
        if self.ctx:
            self.ctx.emit("tool_status", tool="zap", message=status, data=dict(self.status))

    async def scan(self, scan_type: str = "full", timeout_seconds: int = 900, ajax_minutes: int = 0) -> List[Finding]:
        """scan_type: 'shallow' (spider+passive), 'medium'/'full'/'deep' (adds active scan).
        ajax_minutes > 0 also runs the AJAX spider (headless Firefox/Chrome) for at most that long.
        Never returns mock data: a failure is reported as a tool_status and yields no findings."""
        self.notes = []
        if not self.target_url.startswith(("http://", "https://")):
            self._status("skipped", 0, "not an http(s) target")
            return []
        if self.ctx:
            self.ctx.progress(1, "Starting ZAP daemon...", tool="zap")
        try:
            if not await asyncio.to_thread(self.client.start_daemon):
                self._status("missing", 0, getattr(self.client, "error", "") or "the ZAP daemon did not start")
                return []
            self.timed_out = False
            findings = await asyncio.to_thread(self._scan_sync, scan_type, timeout_seconds, ajax_minutes)
        except Exception as e:  # ScanCancelled is a BaseException and propagates
            self._status("failed", 0, str(e)[:400])
            return []
        if self.timed_out:
            self._status("timeout", len(findings),
                         "; ".join([f"stopped after {timeout_seconds} s (partial results kept)"] + self.notes))
        else:
            self._status("ok", len(findings), "; ".join(self.notes))
        return findings
