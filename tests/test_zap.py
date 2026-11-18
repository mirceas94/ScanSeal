"""ZAPDASTScanner with a fake ZAP API client: status events, no mock fallback, fresh session per scan."""
import asyncio
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.events import ScanContext
import tools.zap_tool as zt
from tools.zap_tool import ZAPDASTScanner, ZAPFinding

zt.NEW_SESSION_WAIT = 0     # a failing fake ZAP must not be retried for two minutes
URL = "http://127.0.0.1:8766"
ALERT = ZAPFinding(name="Cross Site Scripting (Reflected)", risk="High", confidence="Medium", description="d",
                   url=URL + "/search", param="q", attack="<x>", evidence="<x>", cwe_id="79", reference="", solution="s")


class FakeClient:
    def __init__(self, start=True, fail=None, done=True):
        self.start, self.fail, self.done, self.calls = start, fail, done, []

    def start_daemon(self):
        return self.start

    def _get(self, path, **kw):
        self.calls.append(path)
        self.kw = getattr(self, "kw", {})
        self.kw[path] = kw
        if self.fail:
            raise RuntimeError(self.fail)
        return {"Result": "OK"}

    def spider(self, url, deadline, on_pct=None):
        self.calls.append("spider")
        return self.done

    def passive_scan(self, deadline, on_pct=None):
        return True

    def ajax_spider(self, url, deadline, minutes, browser, on_pct=None):
        self.calls.append(f"ajax:{browser}:{minutes}")
        return True

    def active_scan(self, url, deadline, on_pct=None):
        self.calls.append("ascan")
        return True

    def get_alerts(self, url):
        return [ALERT]


def run(client, depth="medium", url=URL, ajax=0, **api):
    ev = []
    ctx = ScanContext(on_event=ev.append)
    ctx.plan([("dast", 1)])
    ctx.start_phase("dast")
    s = ZAPDASTScanner(url, ctx, **api)
    s.client = client
    fs = asyncio.run(s.scan(depth, 60, ajax))
    return fs, [e.data for e in ev if e.type == "tool_status"], client.calls


def test_ok_uses_fresh_session_and_reports_status():
    fs, st, calls = run(FakeClient())
    assert len(fs) == 1 and fs[0].tool_source == ["OWASP_ZAP"] and st == [
        {"tool": "zap", "status": "ok", "findings": 1, "detail": ""}]
    assert calls[0] == "core/action/newSession/" and calls.index("core/action/newSession/") < calls.index("spider")
    assert "ascan" in calls and "ascan" not in run(FakeClient(), depth="shallow")[2]


def test_failures_never_return_mock_findings():
    fs, st, _ = run(FakeClient(start=False))
    assert fs == [] and st[0]["status"] == "missing"
    fs, st, _ = run(FakeClient(fail="connection refused"))
    assert fs == [] and st[0]["status"] == "failed" and "connection refused" in st[0]["detail"]
    fs, st, _ = run(FakeClient(), url="ftp://x")
    assert fs == [] and st[0]["status"] == "skipped"
    assert not any("MOCK" in t for f in fs for t in f.tool_source)


def test_timeout_keeps_partial_results():
    fs, st, _ = run(FakeClient(done=False))
    assert len(fs) == 1 and st[0]["status"] == "timeout" and st[0]["findings"] == 1


def test_ajax_spider_runs_only_when_asked_and_a_browser_exists():
    real = zt.headless_browser
    try:
        zt.headless_browser = lambda: "firefox-headless"
        calls = run(FakeClient(), ajax=3)[2]
        assert "ajax:firefox-headless:3" in calls and calls.index("ajax:firefox-headless:3") < calls.index("spider")
        assert not any(c.startswith("ajax") for c in run(FakeClient(), ajax=0)[2])
        zt.headless_browser = lambda: ""
        fs, st, calls = run(FakeClient(), ajax=3)
        assert not any(c.startswith("ajax") for c in calls) and st[0]["status"] == "ok" and "no Firefox or Chrome" in st[0]["detail"]
    finally:
        zt.headless_browser = real


def test_api_imports_are_forced_onto_the_target():
    c = FakeClient()
    fs, st, calls = run(c, url=URL + "/app", api_spec=URL + "/openapi.json", graphql_url=URL + "/graphql")
    assert c.kw["openapi/action/importUrl/"]["hostOverride"] == URL  # spec `servers` never used
    assert c.kw["graphql/action/importUrl/"]["endurl"] == URL + "/graphql"
    assert calls.index("openapi/action/importUrl/") < calls.index("spider") and "OpenAPI imported" in st[0]["detail"]
    c = FakeClient()
    run(c, api_spec=r"C:\specs\o.json")
    assert c.kw["openapi/action/importFile/"] == {"timeout": 300, "file": r"C:\specs\o.json", "target": URL}


def test_failed_import_does_not_fail_the_scan():
    class Bad(FakeClient):
        def _get(self, path, **kw):
            if "import" in path:
                raise RuntimeError("no such add-on")
            return super()._get(path, **kw)
    fs, st, _ = run(Bad(), api_spec=URL + "/o.json")
    assert len(fs) == 1 and st[0]["status"] == "ok" and "OpenAPI import failed: no such add-on" in st[0]["detail"]


def test_profiles_set_ajax_minutes():
    from scanners.scan_config import PROFILES
    assert [PROFILES[p]["zap_ajax_minutes"] for p in ("quick", "standard", "deep")] == [0, 3, 10]


PW, TOKEN = "S3cret-pw", "T0ken-123"


class AuthClient(FakeClient):
    """Answers the auth setup calls; `page` is what the logged-in check fetches, `scoped` whether the replacer
    rule keeps its url, `boom` an exception the spider raises."""
    def __init__(self, page="<p>Welcome admin</p>", scoped=True, boom=None, alert=ALERT):
        super().__init__()
        self.page, self.scoped, self.boom, self.alert, self.posted, self.rule = page, scoped, boom, alert, {}, {}

    def _get(self, path, **kw):
        super()._get(path, **kw)
        if path == "context/action/newContext/":
            return {"contextId": "7"}
        if path == "users/action/newUser/":
            return {"userId": "3"}
        if path == "replacer/view/rules/":
            return {"rules": [self.rule]}
        return {"Result": "OK"}

    def _post(self, path, **kw):
        self.calls.append("POST " + path)
        self.posted[path] = kw
        if path == "replacer/action/addRule/":
            self.rule = {**kw, "url": kw["url"] if self.scoped else ""}
        if path == "core/action/sendRequest/":
            return {"sendRequest": [{"responseHeader": "HTTP/1.1 200 OK\r\n", "responseBody": self.page}]}
        return {"Result": "OK"}

    def spider(self, url, deadline, on_pct=None):
        if self.boom:
            raise self.boom
        return super().spider(url, deadline, on_pct)

    def get_alerts(self, url):
        return [self.alert]


def auth_run(client, **auth):
    from scanners.scan_config import AuthConfig
    return run(client, auth=AuthConfig(**auth))


FORM = dict(login_url=URL + "/login", username="admin", password=PW, logged_in_regex="Welcome admin",
            check_url=URL + "/admin")
TEARDOWN = ["forcedUser/action/setForcedUserModeEnabled/", "replacer/action/removeRule/",
            "context/action/removeContext/", "spider/action/clearExcludedFromScan/",
            "ascan/action/clearExcludedFromScan/", "core/action/newSession/"]


def test_form_login_sets_up_scans_and_tears_down():
    c = AuthClient()
    fs, st, calls = auth_run(c, **FORM)
    assert st[0]["status"] == "ok" and "logged-in indicator matched" in st[0]["detail"] and len(fs) == 1
    assert calls.index("POST core/action/sendRequest/") < calls.index("spider") < len(calls) - len(TEARDOWN)
    assert calls[-len(TEARDOWN):] == TEARDOWN
    assert c.kw["spider/action/excludeFromScan/"]["regex"] == c.kw["ascan/action/excludeFromScan/"]["regex"]
    # ZAP watches for a lost session (redirect to the login page), not for the logged-in text
    assert "POST authentication/action/setLoggedInIndicator/" not in calls
    assert c.posted["authentication/action/setLoggedOutIndicator/"]["loggedOutIndicatorRegex"] == zt.default_logged_out(URL + "/login")
    # credentials only ever go in POST bodies, never in a GET query string
    assert PW in c.posted["users/action/setAuthenticationCredentials/"]["authCredentialsConfigParams"]
    assert PW not in repr(c.kw)


def test_default_logged_out_matches_a_redirect_to_login():
    import re
    rx = zt.default_logged_out(URL + "/account/login")
    assert re.search(rx, "HTTP/1.1 302 Found\r\nLocation: /account/login\r\n")
    assert re.search(rx, "location: http://h/account/login?next=/x")
    assert not re.search(rx, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\nlogin here")


def test_failed_login_fails_the_scan_and_cleans_up():
    c = AuthClient(page="Login failed")
    fs, st, calls = auth_run(c, **FORM)
    assert fs == [] and st[0]["status"] == "failed" and "login failed" in st[0]["detail"]
    assert "spider" not in calls and calls[-len(TEARDOWN):] == TEARDOWN


def test_header_rule_is_scoped_to_the_target_and_secret_redacted():
    leak = ZAPFinding(name="Info leak", risk="Low", confidence="Medium", description="saw Bearer " + TOKEN,
                      url=URL + "/api/me", param="", attack="", evidence="Authorization: Bearer " + TOKEN,
                      cwe_id="200", reference="https://x/?t=" + TOKEN, solution="s")
    c = AuthClient(alert=leak)
    fs, st, calls = auth_run(c, header="Authorization: Bearer " + TOKEN)
    rule = c.posted["replacer/action/addRule/"]
    assert rule["url"] == zt.re.escape(URL) + ".*" and rule["matchString"] == "Authorization"
    assert rule["replacement"] == "Bearer " + TOKEN and TOKEN not in repr(c.kw)
    assert st[0]["status"] == "ok" and "not verified" in st[0]["detail"]
    blob = repr([f.to_dict() for f in fs])
    assert TOKEN not in blob and "[REDACTED]" in blob


def test_unscoped_header_rule_is_refused():
    c = AuthClient(scoped=False)
    fs, st, calls = auth_run(c, header="Authorization: Bearer " + TOKEN)
    assert fs == [] and st[0]["status"] == "failed" and "cannot limit" in st[0]["detail"]
    assert "spider" not in calls and calls[-len(TEARDOWN):] == TEARDOWN


def test_teardown_runs_on_cancel():
    from scanners.events import ScanCancelled
    c = AuthClient(boom=ScanCancelled())
    try:
        auth_run(c, **FORM)
        raise AssertionError("cancel swallowed")
    except ScanCancelled:
        pass
    assert c.calls[-len(TEARDOWN):] == TEARDOWN


if __name__ == "__main__":
    for t in (test_ok_uses_fresh_session_and_reports_status, test_failures_never_return_mock_findings,
              test_timeout_keeps_partial_results, test_ajax_spider_runs_only_when_asked_and_a_browser_exists,
              test_profiles_set_ajax_minutes, test_api_imports_are_forced_onto_the_target,
              test_failed_import_does_not_fail_the_scan, test_form_login_sets_up_scans_and_tears_down,
              test_default_logged_out_matches_a_redirect_to_login, test_failed_login_fails_the_scan_and_cleans_up,
              test_header_rule_is_scoped_to_the_target_and_secret_redacted, test_unscoped_header_rule_is_refused,
              test_teardown_runs_on_cancel):
        t()
    print("all ok")


def test_new_session_retried_while_zap_starts():
    class Slow(FakeClient):
        n = 0

        def _get(self, path, **kw):
            if path == "core/action/newSession/" and self.n < 2:
                self.n += 1
                raise RuntimeError("HTTP 500")
            return super()._get(path, **kw)

    s = ZAPDASTScanner(URL, None)
    s.client = c = Slow()
    zt.NEW_SESSION_WAIT = 30
    try:
        import time
        orig, time.sleep = time.sleep, lambda x: None
        s._new_session()
    finally:
        time.sleep = orig
        zt.NEW_SESSION_WAIT = 0
    assert c.n == 2 and c.calls == ["core/action/newSession/"]
