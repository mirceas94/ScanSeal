"""v0.4.2/v0.4.3: dead-token preflight warning, multi-cookie header serialization, expanded httpx tech map."""
import asyncio
import configparser
import json
import os
import sys
import tempfile
import tomllib
from pathlib import Path
from unittest import mock

import requests

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.dast_scanner import DASTScanner
from scanners.events import ScanContext
from scanners.http_auth import preflight_auth_check
from scanners.scan_config import AuthConfig, ScanConfig
from tools.adapters.base import format_cmd_for_log
from tools.adapters.dalfox import DalfoxAdapter
from tools.adapters.feroxbuster import FeroxbusterAdapter
from tools.adapters.ffuf import FfufAdapter
from tools.adapters.httpx import _TAG_RE, _TECH_MAP, HttpxAdapter, normalize_tech_tags
from tools.adapters.katana import KatanaAdapter
import tools.adapters.nuclei as nuclei_mod
from tools.adapters.nuclei import NucleiAdapter
from tools.adapters.schemathesis import SchemathesisAdapter
from tools.adapters.sqlmap import SqlmapAdapter

URL = "http://127.0.0.1:8766"
SECRET = "super-secret-token-value"
HEADER = f"Authorization: Bearer {SECRET}"
COOKIE = 'Cookie: sid=abc%20def; csrf=123==; role="admin"'
COOKIE_VALUE = 'sid=abc%20def; csrf=123==; role="admin"'


def _parse_simple_yaml(text: str) -> dict:
    """Zero-dependency parser for the flat key/list YAML auth configs written by nuclei/httpx."""
    out: dict = {}
    current_key = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if raw.startswith(("  - ", "- ")) and current_key is not None:
            item = line[2:].strip()
            out[current_key].append(json.loads(item) if item.startswith('"') else item)
        elif ":" in line:
            k, v = line.split(":", 1)
            k, v = k.strip(), v.strip()
            if not v:
                out[k] = []
                current_key = k
            elif v in ("true", "false"):
                out[k] = v == "true"
                current_key = None
            else:
                out[k] = json.loads(v) if v.startswith('"') else v
                current_key = None
    return out


class FakeResponse:
    def __init__(self, status_code=200, headers=None):
        self.status_code = status_code
        self.headers = headers or {}


def test_preflight_auth_check_200_ok():
    resp = FakeResponse(200)
    auth = AuthConfig(header=HEADER)
    with mock.patch("scanners.http_auth.requests.get", return_value=resp) as get:
        out = preflight_auth_check(URL, auth, 7)
    assert out == {"ok": True, "status_code": 200, "reason": ""}
    get.assert_called_once_with(
        URL, headers={"Authorization": f"Bearer {SECRET}"}, timeout=7, allow_redirects=False
    )


def test_preflight_auth_check_401_and_403():
    for code in (401, 403):
        with mock.patch("scanners.http_auth.requests.get", return_value=FakeResponse(code)):
            out = preflight_auth_check(URL, AuthConfig(header=HEADER))
        assert out["ok"] is False and out["status_code"] == code
        assert f"HTTP {code}" in out["reason"]
        assert "token or session may be expired or invalid" in out["reason"]


def test_preflight_auth_check_login_redirects():
    for location in ("/login", "https://example.test/signin?next=/", "/session/new", "/oauth/authorize", "/sso/start"):
        with mock.patch(
            "scanners.http_auth.requests.get",
            return_value=FakeResponse(302, {"Location": location}),
        ):
            out = preflight_auth_check(URL, AuthConfig(header=HEADER))
        assert out["ok"] is False and out["status_code"] == 302, (location, out)
        assert "Target redirected (302)" in out["reason"]
        assert location not in out["reason"] and "token=" not in out["reason"]


def test_preflight_auth_check_custom_logged_out_regex():
    auth = AuthConfig(header=HEADER, logged_out_regex=r"(?i)/session-expired")
    with mock.patch(
        "scanners.http_auth.requests.get",
        return_value=FakeResponse(302, {"Location": "/session-expired?next=/"}),
    ):
        out = preflight_auth_check(URL, auth)
    assert out["ok"] is False and out["status_code"] == 302
    assert "login URL" in out["reason"]


def test_preflight_auth_check_non_login_redirect_is_ok():
    for location in ("/dashboard", "/dashboard?next=/login"):
        with mock.patch(
            "scanners.http_auth.requests.get",
            return_value=FakeResponse(302, {"Location": location}),
        ):
            out = preflight_auth_check(URL, AuthConfig(header=HEADER))
        assert out == {"ok": True, "status_code": 302, "reason": ""}, (location, out)


def test_preflight_auth_check_network_error_returns_none():
    with mock.patch("scanners.http_auth.requests.get", side_effect=requests.ConnectionError("boom")):
        assert preflight_auth_check(URL, AuthConfig(header=HEADER)) is None


def test_preflight_auth_check_without_header_returns_none():
    for auth in (None, AuthConfig(), AuthConfig(header="Cookie:")):
        with mock.patch("scanners.http_auth.requests.get") as get:
            assert preflight_auth_check(URL, auth) is None
        get.assert_not_called()


def test_preflight_auth_check_does_not_leak_location_secrets():
    auth = AuthConfig(header=f"Cookie: session={SECRET}; theme=dark")
    for location in (f"/login?token={SECRET}&next=/", f"/login/{SECRET}"):
        with mock.patch(
            "scanners.http_auth.requests.get",
            return_value=FakeResponse(302, {"Location": location}),
        ):
            out = preflight_auth_check(URL, auth)
        assert out["ok"] is False
        assert SECRET not in json.dumps(out), out


def _run_dast(preflight_result, auth):
    events = []
    ctx = ScanContext(on_event=events.append)
    scanner = DASTScanner(URL)
    scanner.ctx = ctx
    scanner.zap_auth = auth
    scanner.use_zap = False

    async def fake_sensitive(_self):
        return []

    with mock.patch("scanners.dast_scanner.preflight_auth_check", return_value=preflight_result) as pre, \
         mock.patch.object(DASTScanner, "check_sensitive_data_exposure", new=fake_sensitive):
        findings = asyncio.run(scanner.scan(URL))
    assert findings == []
    return events, ctx, pre


def test_dast_scan_emits_auth_preflight_failed_status():
    auth = AuthConfig(header=HEADER)
    cases = [
        (401, "Target returned HTTP 401 with the configured auth header — token or session may be expired or invalid."),
        (403, "Target returned HTTP 403 with the configured auth header — token or session may be expired or invalid."),
        (302, "Target redirected (302) to a login URL with the configured auth header — session or token may be expired."),
    ]
    for code, reason in cases:
        events, ctx, pre = _run_dast({"ok": False, "status_code": code, "reason": reason}, auth)
        pre.assert_called_once_with(URL, auth, 10)
        pills = [e for e in events if e.type == "tool_status" and e.data and e.data.get("tool") == "auth-preflight"]
        assert len(pills) == 1, pills
        assert pills[0].data["status"] == "failed"
        assert pills[0].data["detail"] == reason
        assert ctx.tool_statuses["auth-preflight"]["status"] == "failed"
        assert any(e.type == "log" and reason in e.message for e in events)


def test_dast_scan_scrubs_secret_from_preflight_reason_and_logs():
    auth = AuthConfig(header=HEADER)
    reason = f"Target returned HTTP 401 with the configured auth header {SECRET} — expired."
    events, _ctx, _pre = _run_dast({"ok": False, "status_code": 401, "reason": reason}, auth)
    pills = [e for e in events if e.type == "tool_status" and e.data and e.data.get("tool") == "auth-preflight"]
    assert len(pills) == 1
    assert SECRET not in json.dumps(pills[0].data)
    assert "***" in pills[0].data["detail"]
    assert SECRET not in json.dumps([e.to_dict() for e in events])


def test_dast_scan_healthy_preflight_logs_ok_without_tool_status():
    auth = AuthConfig(header=HEADER)
    events, ctx, pre = _run_dast({"ok": True, "status_code": 200, "reason": ""}, auth)
    pre.assert_called_once_with(URL, auth, 10)
    assert not [e for e in events if e.type == "tool_status" and e.data and e.data.get("tool") == "auth-preflight"]
    assert "auth-preflight" not in ctx.tool_statuses
    assert any(e.type == "log" and "Auth preflight OK (HTTP 200)" in e.message for e in events)


def test_dast_scan_skips_preflight_without_header():
    auth = AuthConfig(login_url=f"{URL}/login", username="u", password="p", logged_in_regex="Sign out")
    events, ctx, pre = _run_dast({"ok": False, "status_code": 401, "reason": "should not run"}, auth)
    pre.assert_not_called()
    assert not [e for e in events if e.type == "tool_status" and e.data and e.data.get("tool") == "auth-preflight"]


def test_multi_cookie_header_serialization_all_adapters():
    cfg = ScanConfig(
        target_url=URL,
        profile="standard",
        auth=AuthConfig(header=COOKIE),
        api_spec="api.json",
    )
    with tempfile.TemporaryDirectory() as wd:
        # feroxbuster: TOML round-trip
        fx = FeroxbusterAdapter(cfg)
        fx_cmd = fx.build_cmd("feroxbuster", URL, wd)
        assert COOKIE_VALUE not in " ".join(fx_cmd)
        fx_data = tomllib.loads((Path(wd) / "ferox-config.toml").read_text(encoding="utf-8"))
        assert fx_data["headers"] == {"Cookie": COOKIE_VALUE}
        assert fx_data["redirects"] is False
        assert fx.cwd == wd

        # ffuf: TOML round-trip
        ff_cmd = FfufAdapter(cfg).build_cmd("ffuf", URL, wd)
        assert COOKIE_VALUE not in " ".join(ff_cmd)
        ff_data = tomllib.loads(Path(ff_cmd[ff_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert ff_data["http"]["headers"] == [COOKIE]
        assert ff_data["http"]["followredirects"] is False

        # katana: raw header file, one header per line
        kat_cmd = KatanaAdapter(cfg).build_cmd("katana", URL, wd)
        assert COOKIE_VALUE not in " ".join(kat_cmd)
        kat_hdr = Path(kat_cmd[kat_cmd.index("-H") + 1]).read_text(encoding="utf-8")
        assert kat_hdr.splitlines() == [COOKIE]

        # nuclei: YAML round-trip
        with mock.patch.object(nuclei_mod, "has_templates", return_value=True):
            nuc_cmd = NucleiAdapter(cfg).build_cmd("nuclei", URL, wd)
        assert COOKIE_VALUE not in " ".join(nuc_cmd)
        nuc_data = _parse_simple_yaml(Path(nuc_cmd[nuc_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert nuc_data["header"] == [COOKIE]
        assert nuc_data["follow-host-redirects"] is True

        # httpx: YAML round-trip
        hx_cmd = HttpxAdapter(cfg).build_cmd("httpx", URL, wd)
        assert COOKIE_VALUE not in " ".join(hx_cmd)
        hx_data = _parse_simple_yaml(Path(hx_cmd[hx_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert hx_data["header"] == [COOKIE]

        # sqlmap: INI round-trip (with '%' doubled for configparser interpolation)
        sm_cmd = SqlmapAdapter(cfg).build_cmd("sqlmap", URL, wd)
        assert COOKIE_VALUE not in " ".join(sm_cmd)
        sm_path = Path(sm_cmd[sm_cmd.index("-c") + 1])
        sm_raw = sm_path.read_text(encoding="utf-8")
        assert "sid=abc%%20def" in sm_raw
        sm_ini = configparser.ConfigParser()
        sm_ini.read_string(sm_raw)
        assert sm_ini.get("Request", "headers") == COOKIE
        assert sm_ini.getboolean("Request", "ignoreRedirects") is True

        # dalfox & schemathesis: single 'Name: value' argv element, masked in logs
        dx_cmd = DalfoxAdapter(cfg).build_cmd("dalfox", URL, wd)
        assert dx_cmd[dx_cmd.index("-H") + 1] == COOKIE
        assert COOKIE_VALUE not in format_cmd_for_log(dx_cmd, wd, cfg.auth.secrets())

        st_cmd = SchemathesisAdapter(cfg).build_cmd("schemathesis", URL, wd)
        assert st_cmd[st_cmd.index("-H") + 1] == COOKIE
        assert COOKIE_VALUE not in format_cmd_for_log(st_cmd, wd, cfg.auth.secrets())


def test_multi_cookie_non_ascii_round_trips_in_toml_and_yaml():
    header = 'Cookie: sid=abc%20def; csrf=123==; role="admin"; theme=\U0001F36A'
    value = header.split(": ", 1)[1]
    cfg = ScanConfig(target_url=URL, auth=AuthConfig(header=header))
    with tempfile.TemporaryDirectory() as wd:
        fx_cmd = FeroxbusterAdapter(cfg).build_cmd("feroxbuster", URL, wd)
        fx_data = tomllib.loads((Path(wd) / "ferox-config.toml").read_text(encoding="utf-8"))
        assert fx_data["headers"]["Cookie"] == value

        ff_cmd = FfufAdapter(cfg).build_cmd("ffuf", URL, wd)
        ff_data = tomllib.loads(Path(ff_cmd[ff_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert ff_data["http"]["headers"] == [header]

        with mock.patch.object(nuclei_mod, "has_templates", return_value=True):
            nuc_cmd = NucleiAdapter(cfg).build_cmd("nuclei", URL, wd)
        nuc_data = _parse_simple_yaml(Path(nuc_cmd[nuc_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert nuc_data["header"] == [header]

        hx_cmd = HttpxAdapter(cfg).build_cmd("httpx", URL, wd)
        hx_data = _parse_simple_yaml(Path(hx_cmd[hx_cmd.index("-config") + 1]).read_text(encoding="utf-8"))
        assert hx_data["header"] == [header]
        assert fx_cmd and ff_cmd and nuc_cmd  # configs generated


def test_cookie_values_scrubbed_from_adapter_error_status():
    cfg = ScanConfig(target_url=URL, auth=AuthConfig(header=COOKIE))
    adapter = HttpxAdapter(cfg)
    adapter._done("failed", 0, f"tool failed with header {COOKIE}")
    assert COOKIE_VALUE not in json.dumps(adapter.status)
    assert "***" in adapter.status["detail"]


def test_tech_map_values_are_valid_nuclei_tags():
    bad = {k: v for k, v in _TECH_MAP.items() if not _TAG_RE.match(v)}
    assert not bad, bad


def test_expanded_tech_map_entries_required_and_normalized():
    required = {
        "astro", "sveltekit", "remix", "vite", "phoenix", "elixir", "hasura", "kong", "minio",
        "prometheus", "harbor", "argocd", "argo cd", "vault", "hashicorp vault", "consul", "ghost",
        "hugo", "directus", "pocketbase", "appwrite", "auth0", "okta", "clerk", "nextcloud",
        "owncloud", "gitea", "gogs", "sonarqube", "nexus", "artifactory", "portainer", "rancher",
        "phpmyadmin", "adminer", "pgadmin", "metabase", "superset", "airflow", "prefect", "n8n",
        "meilisearch", "opensearch", "solr", "rabbitmq", "kafka", "weblogic", "websphere", "jboss",
        "wildfly", "glassfish", "coldfusion", "adobe coldfusion", "sharepoint", "exchange", "citrix",
        "fortinet", "palo alto", "cisco", "f5", "big-ip", "varnish", "fastly", "akamai", "aws",
        "amazon web services", "amazon s3", "s3", "vercel", "netlify", "heroku", "render", "fly.io",
        "spring-boot", "asp.net core", "dotnet", ".net",
    }
    assert required <= set(_TECH_MAP), sorted(required - set(_TECH_MAP))

    expected = {
        "Astro": "astro",
        "SvelteKit": "sveltekit",
        "Remix": "remix",
        "Vite": "vite",
        "Phoenix": "phoenix",
        "Elixir": "elixir",
        "Hasura": "hasura",
        "Kong": "kong",
        "MinIO": "minio",
        "Prometheus": "prometheus",
        "Harbor": "harbor",
        "Argo CD": "argocd",
        "HashiCorp Vault": "vault",
        "Consul": "consul",
        "Ghost": "ghost",
        "Hugo": "hugo",
        "Directus": "directus",
        "PocketBase": "pocketbase",
        "Appwrite": "appwrite",
        "Auth0": "auth0",
        "Okta": "okta",
        "Clerk": "clerk",
        "Nextcloud": "nextcloud",
        "ownCloud": "owncloud",
        "Gitea": "gitea",
        "Gogs": "gogs",
        "SonarQube": "sonarqube",
        "Nexus": "nexus",
        "Artifactory": "artifactory",
        "Portainer": "portainer",
        "Rancher": "rancher",
        "phpMyAdmin": "phpmyadmin",
        "Adminer": "adminer",
        "pgAdmin": "pgadmin",
        "Metabase": "metabase",
        "Superset": "superset",
        "Airflow": "airflow",
        "Prefect": "prefect",
        "n8n": "n8n",
        "Meilisearch": "meilisearch",
        "OpenSearch": "opensearch",
        "Solr": "solr",
        "RabbitMQ": "rabbitmq",
        "Kafka": "kafka",
        "WebLogic": "weblogic",
        "WebSphere": "websphere",
        "JBoss": "jboss",
        "WildFly": "wildfly",
        "GlassFish": "glassfish",
        "ColdFusion": "coldfusion",
        "Adobe ColdFusion": "coldfusion",
        "SharePoint": "sharepoint",
        "Exchange": "exchange",
        "Citrix": "citrix",
        "Fortinet": "fortinet",
        "Palo Alto": "palo-alto",
        "Cisco": "cisco",
        "F5": "f5",
        "BIG-IP": "big-ip",
        "Varnish": "varnish",
        "Fastly": "fastly",
        "Akamai": "akamai",
        "AWS": "aws",
        "Amazon Web Services": "aws",
        "Amazon S3": "s3",
        "Vercel": "vercel",
        "Netlify": "netlify",
        "Heroku": "heroku",
        "Render": "render",
        "Fly.io": "flyio",
        "Spring-Boot": "springboot",
        "ASP.NET Core": "aspnet",
        "dotnet": "dotnet",
        ".NET": "dotnet",
    }
    for raw, tag in expected.items():
        got = normalize_tech_tags([raw])
        assert got == [tag], (raw, got, tag)

    assert normalize_tech_tags(["Nextcloud:28.0.1", "Prometheus:2.45.0", "F5 BIG-IP:16.1"]) == [
        "nextcloud", "prometheus", "big-ip",
    ]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("all ok")
