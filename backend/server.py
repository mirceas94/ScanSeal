"""
Local API for the ScanSeal UI (FastAPI): start/cancel/status, live event stream, history, tools, reports.

Security model (the server only ever listens on loopback, see __main__):
- every route needs the per-run bearer token (constant-time compare); the WebSocket takes it as its first message
- Host and Origin must be loopback names, which stops DNS rebinding and other sites' scripts reaching it
- no CORS headers at all: the UI is served same-origin (by ui_files.py, or through the Vite dev proxy)
- request bodies are capped, unknown fields are rejected, and validation errors never echo the input,
  so a password sent in the scan request cannot come back in an error message
- starting a scan goes through check_scan_allowed, the same consent gate as the desktop GUI
"""

import asyncio
import hmac
import json
import os
import platform
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from dataclasses import fields
from pathlib import Path
from typing import Annotated, Dict, List, Literal, Optional, Union
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field, SecretStr, StrictFloat, StrictInt, StrictStr, StringConstraints

from backend import APP_LICENSE, APP_REPO, APP_VERSION, ai, databases, enrich, latest
from backend.databases import RefreshError
from backend.installer import Installer, InstallError
from backend.jobs import FINAL_STATES, JobManager, ScanBusy, scrub
from backend.settings_store import SettingsError, SettingsStore
from backend.uninstall import Remover, RemoveError
from scanners.auth_gate import AuthorizationError, check_scan_allowed
from scanners.config_file import ConfigFileError, discover_config
from scanners.data_types import Finding, Severity
from scanners.exclude import merge_exclude_paths, validate_exclude_paths
from scanners import sarif_import
from scanners.history import ScanHistory
from scanners.normalize import FindingNormalizer
from scanners.report_export import to_sarif
from scanners.report_html import render_html
from scanners.scan_config import PROFILES, AuthConfig, ScanConfig

MAX_BODY = 256 * 1024
LOOPBACK = {"127.0.0.1", "localhost", "[::1]", "::1"}
WS_AUTH_TIMEOUT = 5.0


class AuthIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    header: SecretStr = SecretStr("")
    login_url: str = ""
    username: str = ""
    password: SecretStr = SecretStr("")
    username_field: str = "username"
    password_field: str = "password"
    logged_in_regex: str = ""
    check_url: str = ""
    logged_out_regex: str = ""
    logout_regex: Optional[str] = None


class SuppressIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal["false_positive", "accepted"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    expires_days: Optional[int] = Field(default=None, ge=1, le=365)    # None = until undone


class AIConfigIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    provider: Literal["openrouter", "custom"]
    base_url: Annotated[str, StringConstraints(max_length=500)] = ""     # ignored for openrouter
    model: Annotated[str, StringConstraints(max_length=200)] = ""
    api_key: Optional[SecretStr] = None      # None or "": keep the saved key for this host
    clear_key: bool = False


class AIFindingIn(BaseModel):
    """The client names a stored finding; the server builds the text (the client cannot add any)."""
    model_config = ConfigDict(extra="forbid")
    scan_id: int
    finding_id: Annotated[str, StringConstraints(max_length=100)]
    consent_host: Optional[Annotated[str, StringConstraints(max_length=300)]] = None   # the host the user agreed to


class InstallManyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tools: List[Annotated[str, StringConstraints(max_length=40)]] = Field(min_length=1, max_length=20)   # names, mapped to winget ids by the server


class RemoveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    delete_data: bool = False     # also the tool's own data folders; never a path from the request


class PruneIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    older_than_days: int = Field(ge=1, le=3650)
    dry_run: bool = False


class ConfigPreviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_path: Annotated[str, StringConstraints(max_length=1000)] = ""


class ProjectIn(BaseModel):
    """Saved scan preset. Never accepts auth/authorized: extra="forbid" rejects them with 422."""
    model_config = ConfigDict(extra="forbid")
    name: Optional[Annotated[str, StringConstraints(max_length=200)]] = None
    target_url: Annotated[str, StringConstraints(max_length=2000)] = ""
    source_path: Annotated[str, StringConstraints(max_length=1000)] = ""
    repo_url: Annotated[str, StringConstraints(max_length=300)] = ""
    shallow: bool = False
    profile: str = "standard"
    api_spec: Annotated[str, StringConstraints(max_length=2000)] = ""
    graphql_url: Annotated[str, StringConstraints(max_length=2000)] = ""
    scope: List[Annotated[str, StringConstraints(max_length=200)]] = Field(default_factory=list)
    tools: Dict[str, bool] = Field(default_factory=dict)
    licenses: bool = False


class SettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    timeout_multiplier: Union[StrictInt, StrictFloat] = 1.0
    tool_timeouts: Dict[str, StrictInt] = Field(default_factory=dict)
    exclude_paths: List[StrictStr] = Field(default_factory=list)


class BulkSuppressIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_ids: List[Annotated[str, StringConstraints(max_length=100)]] = Field(min_length=1, max_length=500)
    status: Literal["false_positive", "accepted"]
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
    expires_days: Optional[int] = Field(default=None, ge=1, le=365)
    days: Optional[int] = Field(default=None, ge=1, le=365)


class RevokeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_url: str
    source_path: str
    finding_id: str


class RevokeSuppressionsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    items: List[RevokeItem] = Field(min_length=1, max_length=500)


class ScanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    target_url: str = ""
    source_path: str = ""
    repo_url: Annotated[str, StringConstraints(max_length=300)] = ""
    shallow: bool = False
    licenses: bool = False
    profile: str = "standard"
    phases: Dict[str, bool] = Field(default_factory=dict)
    authorized: bool = False
    scope: List[str] = Field(default_factory=list)
    tools: Dict[str, bool] = Field(default_factory=dict)
    api_spec: str = ""
    graphql_url: str = ""
    auth: AuthIn = Field(default_factory=AuthIn)
    project_id: Optional[int] = None
    exclude_paths: List[str] = Field(default_factory=list)

    def to_config(self) -> ScanConfig:
        a = self.auth
        extra = {} if a.logout_regex is None else {"logout_regex": a.logout_regex}
        auth = AuthConfig(header=a.header.get_secret_value(), login_url=a.login_url, username=a.username,
                          password=a.password.get_secret_value(), username_field=a.username_field,
                          password_field=a.password_field, logged_in_regex=a.logged_in_regex,
                          check_url=a.check_url, logged_out_regex=a.logged_out_regex, **extra)
        return ScanConfig(target_url=self.target_url, source_path=self.source_path, profile=self.profile,
                          phases=self.phases, authorized=self.authorized, scope=self.scope, tools=self.tools,
                          api_spec=self.api_spec, graphql_url=self.graphql_url, auth=auth,
                          repo_url=self.repo_url, shallow=self.shallow, licenses=self.licenses,
                          project_id=self.project_id, exclude_paths=list(self.exclude_paths))


def _host_ok(host_header: str) -> bool:
    host = host_header.strip().lower()
    if host.startswith("["):
        host = host[:host.find("]") + 1]
    else:
        host = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
    return host in LOOPBACK


def _origin_ok(origin: Optional[str], extra: set) -> bool:
    if not origin:
        return True     # non-browser clients (tests, curl) send none; the bearer token still applies
    if origin in extra:
        return True
    parts = urlsplit(origin)
    return parts.scheme in ("http", "https") and (parts.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}


def _to_findings(rows: List[dict]) -> List[Finding]:
    names = {f.name for f in fields(Finding)}
    out = []
    for r in rows:
        d = {k: v for k, v in r.items() if k in names}
        d["severity"] = Severity(d.get("severity", "Info"))
        out.append(Finding(**d))
    return out


def _open_folder(path: Path) -> None:
    """Open a fixed local directory in the OS file manager (never called with user-supplied paths)."""
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        os.startfile(str(path))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])


def _default_on(name: str, switchable: bool, profile: str, settings: dict) -> bool:
    """Does a tool run in this profile when the user changes nothing? Mirrors the orchestrator: ZAP always runs
    (its depth follows the profile), Nmap follows the profile, adapters follow ScanConfig.tool_enabled (tier + opt-in)."""
    if not switchable or name == "zap":
        return True
    if name == "nmap":
        return bool(settings["nmap"])
    return ScanConfig(profile=profile).tool_enabled(name)


def create_app(token: str, history_db=None, output_dir: Optional[Path] = None,
               allowed_origins: Optional[List[str]] = None, jobs: Optional[JobManager] = None,
               ui_dir: Optional[Path] = None, launch_nonce: Optional[str] = None,
               installer: Optional[Installer] = None, refresher: Optional[databases.Refresher] = None,
               remover: Optional[Remover] = None, ai_settings: Optional[ai.AISettings] = None,
               settings_store: Optional[SettingsStore] = None) -> FastAPI:
    if len(token or "") < 16:
        raise ValueError("API token must be at least 16 characters.")
    extra_origins = set(allowed_origins or [])
    manager = jobs or JobManager(history_db=history_db, output_dir=output_dir)
    store = settings_store if settings_store is not None else SettingsStore()
    @asynccontextmanager
    async def lifespan(_app):
        yield
        # stop the ZAP daemon this process started; uvicorn's graceful stop runs this, a plain atexit may not run
        from tools.zap_tool import shutdown_daemon
        await asyncio.to_thread(shutdown_daemon)

    app = FastAPI(title="ScanSeal API", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    _hist: List[ScanHistory] = []

    def history() -> ScanHistory:      # one instance: its constructor creates and migrates the schema
        if not _hist:
            _hist.append(ScanHistory(history_db))
        return _hist[0]

    def _live(row: dict) -> dict:
        """A row still 'running' that is not this server's live scan belongs to a scan whose process died: it never
        stored findings, so it is shown as failed (display only, the row is not rewritten)."""
        if row.get("status") == "running" and row.get("id") != manager.live_scan_id():
            return {**row, "status": "failed"}
        return row

    def token_ok(candidate: str) -> bool:
        return hmac.compare_digest(candidate.encode(), token.encode())

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if not _host_ok(request.headers.get("host", "")) or not _origin_ok(request.headers.get("origin"), extra_origins):
            return JSONResponse({"detail": "Forbidden host or origin."}, status_code=403)
        if "transfer-encoding" in request.headers:     # a chunked body has no length to check against MAX_BODY
            return JSONResponse({"detail": "Send a Content-Length; chunked bodies are not accepted."}, status_code=411)
        importing = request.url.path == "/api/history/import"      # the one route that takes a whole file
        try:
            too_big = int(request.headers.get("content-length") or 0) > (sarif_import.MAX_BYTES if importing else MAX_BODY)
        except ValueError:
            return JSONResponse({"detail": "Bad Content-Length."}, status_code=400)
        if too_big:
            return JSONResponse({"detail": "That file is larger than 5 MB, the most that can be imported." if importing
                                 else "Request body too large."}, status_code=413)
        if ui_dir and request.method in ("GET", "HEAD") and not request.url.path.startswith("/api"):
            return await call_next(request)     # the built UI: public files, no data (see ui_files.py)
        auth = request.headers.get("authorization", "")
        if not (auth.startswith("Bearer ") and token_ok(auth[7:])):
            return JSONResponse({"detail": "Missing or wrong API token."}, status_code=401,
                                headers={"WWW-Authenticate": "Bearer"})
        return await call_next(request)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        # never echo `input`: it may hold the password or header of an authenticated scan
        errors = [{"field": ".".join(str(p) for p in e["loc"] if p != "body"), "message": e["msg"]}
                  for e in exc.errors()]
        return JSONResponse({"detail": "Invalid request.", "errors": errors}, status_code=422)

    # ---- repo config preview (.scanseal.toml) ----------------------------
    @app.post("/api/config-preview")
    def config_preview(body: ConfigPreviewIn):
        raw = (body.source_path or "").strip()
        if not raw or "\x00" in raw:
            return {"found": False}
        try:
            cfg = discover_config(raw)
        except ConfigFileError as e:
            return {"found": True, "error": e.user_message}
        if cfg is None:
            return {"found": False}
        return {"found": True, "config": cfg.to_dict()}

    # ---- user settings (timeouts & path exclusions) ----------------------
    @app.get("/api/settings")
    def settings_get():
        return store.load()

    @app.put("/api/settings")
    def settings_put(body: SettingsIn):
        try:
            return store.save(body.model_dump())
        except SettingsError as e:
            raise HTTPException(422, str(e))

    @app.post("/api/settings/reset")
    def settings_reset():
        return store.reset()

    # ---- saved projects (scan presets) -----------------------------------
    @app.get("/api/projects")
    def projects_list():
        return history().list_projects()

    @app.post("/api/projects", status_code=201)
    def project_create(body: ProjectIn):
        try:
            return history().create_project(body.model_dump(exclude_unset=True))
        except ValueError as e:
            msg = str(e)
            raise HTTPException(409 if "already exists" in msg else 422, msg)

    @app.put("/api/projects/{project_id}")
    def project_update(project_id: int, body: ProjectIn):
        if not history().get_project(project_id):
            raise HTTPException(404, "Unknown project.")
        try:
            updated = history().update_project(project_id, body.model_dump(exclude_unset=True))
        except ValueError as e:
            msg = str(e)
            raise HTTPException(409 if "already exists" in msg else 422, msg)
        if updated is None:
            raise HTTPException(404, "Unknown project.")
        return updated

    @app.delete("/api/projects/{project_id}", status_code=204)
    def project_delete(project_id: int):
        if not history().delete_project(project_id):
            raise HTTPException(404, "Unknown project.")

    # ---- scans -----------------------------------------------------------
    @app.post("/api/scans", status_code=202)
    def start_scan(body: ScanIn):
        if body.project_id is not None and not history().get_project(body.project_id):
            raise HTTPException(404, "Unknown project.")
        try:
            config = body.to_config()
            validated_excludes = validate_exclude_paths(body.exclude_paths)
            user_settings = store.load()
            config.timeout_multiplier = user_settings.get("timeout_multiplier")
            config.tool_timeouts = dict(user_settings.get("tool_timeouts") or {})
            config.exclude_paths = merge_exclude_paths(user_settings.get("exclude_paths") or [], validated_excludes)
            check_scan_allowed(config)
        except (AuthorizationError, ValueError) as e:       # some messages quote the input: scrub credentials
            secrets = AuthConfig(header=body.auth.header.get_secret_value(),
                                 password=body.auth.password.get_secret_value()).secrets()
            raise HTTPException(422, scrub(str(e), secrets))
        # a tool half installed, half removed, or a database half downloaded would fail the scan in confusing ways
        busy = ("A tool is being installed or updated" if installer.status().get("state") == "running" else
                "A tool is being removed" if remover.running() else
                "Scanner databases are being updated" if refresher.status().get("state") == "running" else "")
        if busy:
            raise HTTPException(409, f"{busy}. Start the scan when it finishes.")
        try:
            job = manager.start(config)
        except ScanBusy as e:
            raise HTTPException(409, str(e))
        return {"id": job.id, "state": job.state}

    @app.get("/api/scans/current")
    def current_scan():
        job = manager.running()
        return job.status() if job else None

    @app.get("/api/scans/{job_id}")
    def scan_status(job_id: str):
        job = manager.get(job_id)
        if not job:
            raise HTTPException(404, "Unknown scan.")
        return job.status()

    @app.post("/api/scans/{job_id}/cancel")
    def cancel_scan(job_id: str):
        job = manager.get(job_id)
        if not job:
            raise HTTPException(404, "Unknown scan.")
        if job.state == "running":
            job.cancel.cancel()
        return job.status()

    @app.websocket("/api/scans/{job_id}/stream")
    async def stream(ws: WebSocket, job_id: str, since: int = 0):
        if not _host_ok(ws.headers.get("host", "")) or not _origin_ok(ws.headers.get("origin"), extra_origins):
            await ws.close(code=4403)
            return
        await ws.accept()
        try:
            first = json.loads(await asyncio.wait_for(ws.receive_text(), WS_AUTH_TIMEOUT))
            if not (isinstance(first, dict) and isinstance(first.get("token"), str) and token_ok(first["token"])):
                raise ValueError
        except WebSocketDisconnect:     # client left before sending the token: nothing to close
            return
        except (asyncio.TimeoutError, ValueError):
            await ws.close(code=4401)
            return
        job = manager.get(job_id)
        if not job:
            await ws.close(code=4404)
            return
        index = max(0, since)
        try:
            while True:
                batch = job.since(index)
                for ev in batch:
                    await ws.send_json(ev)
                index += len(batch)
                if job.state in FINAL_STATES and not job.since(index):
                    await ws.send_json({"type": "end", "state": job.state, "history_id": job.history_id})
                    break
                await asyncio.sleep(0.2)
        except WebSocketDisconnect:
            return
        await ws.close()

    # ---- profiles / tools ------------------------------------------------
    @app.get("/api/profiles")
    def profiles():
        return [{"id": k, "label": v["label"], "active": v["zap_depth"] != "shallow" or v["nmap"]}
                for k, v in PROFILES.items()]

    @app.get("/api/tools")
    def tools(tier: Optional[str] = None):
        from scanners.scan_config import PROFILES, SWITCHABLE_WIRED
        from tools.adapters import ADAPTERS
        from tools.registry import health_check
        rows = health_check(tier)
        for r in rows:  # what the New scan screen needs to draw a correct toggle
            name = r["name"]
            r["in_scan"] = bool(r.get("wired"))                      # false: not a scan tool (e.g. Syft = SBOM export)
            r["switchable"] = r["in_scan"] and (name in ADAPTERS or name in SWITCHABLE_WIRED)
            r["opt_in"] = name in ADAPTERS and not ADAPTERS[name].default_on   # off unless switched on by hand
            r["removable"] = bool(r.get("removable")) or (r["installed"] and remover.can_remove(name))   # winget: the manifest says we installed it
            r["defaults"] = {pid: _default_on(name, r["switchable"], pid, s) for pid, s in PROFILES.items()}
        return rows

    installer = installer or Installer(busy=lambda: manager.running() is not None)
    refresher = refresher or databases.Refresher(busy=lambda: manager.running() is not None)

    @app.post("/api/tools/latest")      # POST: it contacts api.github.com and pypi.org, so only an explicit click triggers it
    def tool_latest():
        return latest.check(winget_nothing=latest.winget_has_nothing)

    @app.get("/api/tools/databases")
    def tool_databases():
        return databases.status()

    @app.post("/api/tools/databases/refresh", status_code=202)
    def tool_databases_refresh(body: InstallManyIn):
        try:
            return refresher.start(body.tools)
        except RefreshError as e:
            raise HTTPException(e.status, str(e))

    @app.get("/api/tools/databases/refresh")
    def tool_databases_refresh_status():
        return refresher.status()

    @app.post("/api/tools/upgrade", status_code=202)
    def tool_upgrade(body: InstallManyIn):
        _no_removal()
        try:
            return installer.start_many(body.tools, upgrade=True)
        except InstallError as e:
            raise HTTPException(e.status, str(e))

    @app.post("/api/tools/install", status_code=202)
    def tool_install_many(body: InstallManyIn):
        _no_removal()
        try:
            return installer.start_many(body.tools)
        except InstallError as e:
            raise HTTPException(e.status, str(e))

    @app.post("/api/tools/{name}/install", status_code=202)
    def tool_install(name: str):
        _no_removal()
        try:
            return installer.start(name)
        except InstallError as e:
            raise HTTPException(e.status, str(e))

    @app.get("/api/tools/install")
    def tool_install_status():
        return installer.status()

    remover = remover or Remover(busy=lambda: manager.running() is not None,
                                 installing=lambda: installer.status().get("state") == "running")

    def _no_removal():     # a winget uninstall and an install would fight over the same installer
        if remover.running():
            raise HTTPException(409, "A tool is being removed. Wait for it to finish.")

    @app.get("/api/tools/remove")             # progress of a winget removal (the others finish within the request)
    def tool_remove_status():
        return remover.status()

    @app.get("/api/tools/{name}/remove")      # what a removal would delete, for the confirm dialog
    def tool_remove_plan(name: str):
        try:
            return remover.plan(name)
        except RemoveError as e:
            raise HTTPException(e.status, str(e))

    @app.post("/api/tools/{name}/remove")
    def tool_remove(name: str, body: RemoveIn):
        try:
            return remover.remove(name, body.delete_data)
        except RemoveError as e:
            raise HTTPException(e.status, str(e))

    # ---- AI help (7.2a): settings and a connection test; the key never comes back -----
    ai_settings = ai_settings or ai.AISettings()

    @app.get("/api/ai/config")
    def ai_config():
        return ai_settings.public()

    @app.put("/api/ai/config")
    def ai_config_save(body: AIConfigIn):
        key = body.api_key.get_secret_value() if body.api_key else None
        try:
            return ai_settings.save(body.provider, body.base_url, body.model, key, body.clear_key)
        except ai.AIError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/ai/test")       # POST: it contacts the provider, so only an explicit click triggers it
    def ai_test():
        try:
            return ai_settings.test()
        except ai.AIError as e:
            raise HTTPException(400, str(e))

    def _stored_finding(scan_id: int, finding_id: str) -> dict:
        for f in _scan(scan_id).get("findings") or []:
            if f.get("id") == finding_id:
                return f
        raise HTTPException(404, "Unknown finding.")

    @app.post("/api/ai/prompt")     # contacts nobody: the exact text Explain would send, and where
    def ai_prompt(body: AIFindingIn):
        return ai_settings.preview(_stored_finding(body.scan_id, body.finding_id))

    @app.post("/api/ai/explain")
    def ai_explain(body: AIFindingIn):
        f = _stored_finding(body.scan_id, body.finding_id)
        try:
            return ai_settings.explain(f, body.consent_host)
        except ai.ConsentNeeded as e:
            raise HTTPException(409, str(e))
        except ai.AIError as e:
            raise HTTPException(400, str(e))

    # ---- history ---------------------------------------------------------
    @app.get("/api/history")
    def history_list(limit: int = Query(50, ge=1, le=500), target_url: Optional[str] = None,
                     project_id: Optional[int] = None):
        return [_live(r) for r in history().list_scans(limit, target_url, project_id=project_id)]

    @app.get("/api/history/trends")     # before /api/history/{scan_id}: "trends" must not parse as an int scan id
    def history_trends(project_id: Optional[int] = None, target_url: str = "", source_path: str = "",
                       limit: int = Query(30, ge=1, le=100)):
        return history().get_trends(project_id=project_id, target_url=target_url, source_path=source_path, limit=limit)

    def _scan(scan_id: int) -> dict:
        s = history().get_scan(scan_id)
        if not s:
            raise HTTPException(404, "Unknown scan.")
        return _live(s)

    @app.get("/api/history/{scan_id}")
    def history_get(scan_id: int):
        s = _scan(scan_id)
        s["enrichment"] = enrich.apply(s["findings"])      # EPSS and KEV are added when read, never stored
        return s

    @app.post("/api/history/import", status_code=201)
    async def history_import(request: Request, name: Annotated[str, Query(max_length=200)] = "file.sarif"):
        """A SARIF 2.1.0 file (the raw request body) becomes a finished scan in History. Untrusted input: see scanners/sarif_import.py."""
        raw = await request.body()

        def build():
            found, tools = sarif_import.parse_sarif(raw)
            norm = FindingNormalizer()
            for f in found:
                norm.add(f, "imported")
            return [f.to_dict() for f in norm.findings], tools
        try:
            rows, tools = await asyncio.to_thread(build)
        except sarif_import.SarifError as e:
            raise HTTPException(422, str(e))
        label = "".join(c for c in name.replace("\\", "/").rsplit("/", 1)[-1] if c.isprintable())[:100] or "file.sarif"
        return {"id": history().import_scan(label, rows, tools), "total": len(rows)}

    @app.get("/api/enrichment")
    def enrichment_status():
        return enrich.status()

    @app.post("/api/enrichment/refresh")
    def enrichment_refresh():
        """Downloads the EPSS and KEV files. Only when the user asks; the two hosts are fixed in backend/enrich.py."""
        try:
            return enrich.refresh()
        except RuntimeError:
            raise HTTPException(409, "A refresh is already running.")

    @app.delete("/api/history/{scan_id}", status_code=204)
    def history_delete(scan_id: int):
        _scan(scan_id)
        if scan_id == manager.live_scan_id():     # its findings are written when it ends: cancel it first
            raise HTTPException(409, "This scan is still running. Cancel it first, then delete it.")
        history().delete_scan(scan_id)

    @app.post("/api/history/prune")
    def history_prune(body: PruneIn):
        n = history().prune_scans(body.older_than_days, exclude_scan_id=manager.live_scan_id(), dry_run=body.dry_run)
        st = history().stats()
        return {"deleted": 0 if body.dry_run else n, "would_delete": n, "remaining": st["scan_count"], "db_bytes": st["db_bytes"]}

    # ---- system / about / updates ----------------------------------------
    @app.get("/api/system")
    def system_info():
        st = history().stats()
        return {
            "version": APP_VERSION,
            "packaged": bool(getattr(sys, "frozen", False)),
            "python": platform.python_version(),
            "os": f"{platform.system()} {platform.release()}".strip(),
            "license": APP_LICENSE,
            "repo_url": f"https://github.com/{APP_REPO}",
            "data_dir": st["data_dir"],
            "history_db": st["db_path"],
            "db_bytes": st["db_bytes"],
            "scan_count": st["scan_count"],
            "oldest_scan": st["oldest_scan"],
        }

    @app.post("/api/app/latest")    # POST: contacts api.github.com only on an explicit click
    def app_latest():
        return latest.check_app(APP_VERSION)

    @app.post("/api/system/open-data-dir")
    def open_data_dir():
        target = history().path.parent
        try:
            _open_folder(target)
        except Exception as e:
            raise HTTPException(500, f"Could not open data folder: {e}")
        return {"opened": True, "path": str(target)}

    @app.get("/api/history/{scan_id}/diff")
    def history_diff(scan_id: int, against: Optional[int] = None):
        _scan(scan_id)
        old = against if against is not None else history().previous_scan_id(scan_id)
        if old is None:
            raise HTTPException(404, "No earlier scan of the same target to compare with.")
        _scan(old)
        return history().diff(old, scan_id)

    # ---- suppressed findings (false positive / accepted risk) ----------------
    # The target comes from the stored scan, never from the client; the finding must be one of that scan's findings.
    @app.post("/api/history/{scan_id}/findings/{finding_id}/suppress", status_code=204)
    def suppress_finding(scan_id: int, finding_id: str, body: SuppressIn):
        _scan(scan_id)
        if not history().suppress(scan_id, finding_id[:100], body.status, body.reason, body.expires_days):
            raise HTTPException(404, "This finding is not in that scan.")

    @app.delete("/api/history/{scan_id}/findings/{finding_id}/suppress", status_code=204)
    def unsuppress_finding(scan_id: int, finding_id: str):
        _scan(scan_id)
        if not history().unsuppress(scan_id, finding_id[:100]):
            raise HTTPException(404, "This finding is not in that scan.")

    @app.post("/api/history/{scan_id}/findings/suppress-bulk")
    def suppress_findings_bulk(scan_id: int, body: BulkSuppressIn):
        _scan(scan_id)
        days = body.expires_days if body.expires_days is not None else body.days
        try:
            count = history().suppress_bulk(scan_id, [fid[:100] for fid in body.finding_ids],
                                            body.status, body.reason, days=days)
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {"suppressed": count}

    @app.get("/api/suppressions")
    def suppressions_list(status: Optional[Literal["false_positive", "accepted"]] = None,
                          target: Optional[str] = None,
                          expiring_within_days: Optional[int] = Query(default=None, ge=1, le=365),
                          include_expired: bool = True):
        try:
            return history().list_suppressions(status=status, target=target,
                                               expiring_within_days=expiring_within_days,
                                               include_expired=include_expired)
        except ValueError as e:
            raise HTTPException(422, str(e))

    @app.post("/api/suppressions/revoke")
    def suppressions_revoke(body: RevokeSuppressionsIn):
        try:
            count = history().revoke_suppressions([item.model_dump() for item in body.items])
        except ValueError as e:
            raise HTTPException(422, str(e))
        return {"revoked": count}

    # ---- reports ---------------------------------------------------------
    @app.get("/api/history/{scan_id}/report.{fmt}")
    def report(scan_id: int, fmt: str):
        s = _scan(scan_id)
        s["enrichment"] = enrich.apply(s["findings"])
        target = s["target_url"] or s["source_path"]
        name = f"security-report-{scan_id}"
        # suppressed findings are not part of the report; the JSON keeps them (with the reason) as an audit trail
        hidden = [f for f in s["findings"] if "suppressed" in f]
        s = {**s, "findings": [f for f in s["findings"] if "suppressed" not in f]}
        if fmt == "html":
            return Response(render_html(s["findings"], target, s["tools"], suppressed=len(hidden),
                                        enrichment=s["enrichment"], exclude_paths=s.get("exclude_paths"),
                                        excluded_count=s.get("excluded_count", 0)),
                            media_type="text/html; charset=utf-8",
                            headers={"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
        if fmt == "json":
            return Response(json.dumps({"scan": {k: v for k, v in s.items() if k != "findings"},
                                        "findings": s["findings"], "suppressed": hidden}, indent=2),
                            media_type="application/json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
        if fmt == "sarif":
            return Response(json.dumps(to_sarif(_to_findings(s["findings"])), indent=2),
                            media_type="application/sarif+json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'})
        if fmt == "pdf":
            from scanners.report_pdf import PdfError, write_pdf
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    out = str(Path(tmp) / "r.pdf")
                    write_pdf(s["findings"], out, target, s["tools"], enrichment=s["enrichment"],
                              exclude_paths=s.get("exclude_paths"), excluded_count=s.get("excluded_count", 0))
                    data = Path(out).read_bytes()
            except PdfError as e:
                raise HTTPException(503, str(e))
            return Response(data, media_type="application/pdf",
                            headers={"Content-Disposition": f'attachment; filename="{name}.pdf"'})
        if fmt == "sbom":
            from scanners.sbom import SbomError, write_sbom
            if not s["source_path"]:
                raise HTTPException(422, "This scan had no source folder, so there is nothing to inventory.")
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    out = str(Path(tmp) / "sbom.json")
                    write_sbom(s["source_path"], out)
                    data = Path(out).read_bytes()
            except SbomError as e:
                raise HTTPException(503, str(e))
            return Response(data, media_type="application/vnd.cyclonedx+json",
                            headers={"Content-Disposition": f'attachment; filename="{name}.cdx.json"'})
        raise HTTPException(404, "Unknown report format: use html, json, sarif, pdf or sbom.")

    if ui_dir:
        from backend.ui_files import add_ui
        add_ui(app, Path(ui_dir), token, launch_nonce)   # last: its catch-all must not shadow an API route
    return app
