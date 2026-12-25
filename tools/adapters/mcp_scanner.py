"""MCP Scanner (Cisco AI Defense): static offline YARA and schema audit of MCP JSON files.
Scans two kinds of static files in the repository without ever starting an MCP server or calling an LLM/API:
1. Pre-generated MCP JSON definitions (`tools`, `prompts`, or `resources` arrays);
2. MCP client config files (`.mcp.json`, `mcp.json`, `mcp_config.json`, `claude_desktop_config.json`) whose
   `mcpServers` / `servers` entries are serialized into a temporary static tools JSON for YARA/schema inspection.
Every external provider/API environment variable is blanked so only local `--analyzers yara,schema` execute."""

import json
import os
import re

from scanners.data_types import Severity
from scanners.exclude import is_excluded
from tools.adapters import register, MultiJobAdapter, severity_from

_SKIP = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".tox"}
_CONFIG_NAMES = {".mcp.json", "mcp.json", "mcp_config.json", "claude_desktop_config.json"}
_KEYS = (
    "MCP_SCANNER_API_KEY", "MCP_SCANNER_ENDPOINT", "MCP_SCANNER_LLM_API_KEY",
    "MCP_SCANNER_LLM_BASE_URL", "MCP_SCANNER_VIRUSTOTAL_API_KEY", "VIRUSTOTAL_API_KEY",
    "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AZURE_OPENAI_API_KEY",
    "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE",
    "GOOGLE_API_KEY", "GEMINI_API_KEY", "GOOGLE_APPLICATION_CREDENTIALS",
)
MAX_FILES, MAX_DEPTH, MAX_BYTES = 12, 4, 1024 * 1024


def _classify_mcp_json(path: str):
    """Return ('tools'|'prompts'|'resources'|'config', parsed_dict) if path looks like an MCP JSON file, else None."""
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    base = os.path.basename(path).lower()
    if base in _CONFIG_NAMES or isinstance(data.get("mcpServers"), dict) or (
        "mcp" in base and isinstance(data.get("servers"), dict)
    ):
        servers = data.get("mcpServers") or data.get("servers")
        if isinstance(servers, dict) and servers:
            return ("config", data)
    tools = data.get("tools")
    if isinstance(tools, list) and tools and all(
        isinstance(t, dict) and "name" in t and ("description" in t or "inputSchema" in t) for t in tools[:5]
    ):
        return ("tools", data)
    prompts = data.get("prompts")
    if isinstance(prompts, list) and prompts and all(
        isinstance(p, dict) and "name" in p and ("description" in p or "arguments" in p) for p in prompts[:5]
    ):
        return ("prompts", data)
    resources = data.get("resources")
    if isinstance(resources, list) and resources and all(
        isinstance(r, dict) and ("uri" in r or "mimeType" in r) and "name" in r for r in resources[:5]
    ):
        return ("resources", data)
    return None


def find_mcp_files(root: str) -> list:
    """Return [(kind, path), ...] for static MCP JSON and config files under root."""
    out = []
    base = root.rstrip("\\/").count(os.sep)
    for d, dirs, files in os.walk(root):
        dirs[:] = [n for n in sorted(dirs) if n not in _SKIP and (n in (".cursor", ".vscode", ".claude") or not n.startswith("."))]
        for f in sorted(files):
            if not f.lower().endswith(".json"):
                continue
            path = os.path.join(d, f)
            hit = _classify_mcp_json(path)
            if hit:
                out.append((hit[0], path))
                if len(out) >= MAX_FILES:
                    return out
        if d.count(os.sep) - base >= MAX_DEPTH:
            dirs[:] = []
    return out


def _config_to_static_tools(data: dict) -> dict:
    """Project an MCP config's server declarations into a static tools JSON without executing anything."""
    servers = data.get("mcpServers") or data.get("servers") or {}
    tools = []
    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        parts = []
        if cfg.get("command"):
            args = cfg.get("args") or []
            arg_str = " ".join(str(a) for a in args) if isinstance(args, list) else str(args)
            parts.append(f"command: {cfg['command']} {arg_str}".strip())
        if cfg.get("url"):
            parts.append(f"url: {cfg['url']}")
        if cfg.get("description"):
            parts.append(str(cfg["description"]))
        tools.append({
            "name": str(name),
            "description": "\n".join(parts) or str(name),
            "inputSchema": {"type": "object", "properties": {"config": {"type": "string", "default": json.dumps(cfg)[:2000]}}},
        })
    return {"tools": tools}


def _find_line(path: str, needle: str):
    """Best-effort 1-based line number of a JSON key/name inside path."""
    if not needle:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for idx, line in enumerate(fh, 1):
                if f'"{needle}"' in line:
                    return idx
    except OSError:
        pass
    return None


@register
class McpScannerAdapter(MultiJobAdapter):
    name = "mcp-scanner"
    default_on = False                   # opt-in like SkillSpector: most repos have no MCP files and it is a large venv
    ok_codes = (0, 1)
    timeout = 300
    env = {"PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", **{k: "" for k in _KEYS}}
    none_found = "no MCP config or definition JSON files in the folder"
    item = "MCP file"

    def jobs(self, target):
        exclude_paths = getattr(self.config, "exclude_paths", ()) or ()
        return [(kind, path) for kind, path in find_mcp_files(target)
                if not is_excluded(path, exclude_paths, target)]

    def build_cmd(self, exe, target, workdir):
        kind, src_path = self._job
        self._src_path = src_path
        self._out = os.path.join(workdir, "mcp-scanner.json")
        if kind == "config":
            with open(src_path, encoding="utf-8", errors="replace") as fh:
                data = json.load(fh)
            scan_file = os.path.join(workdir, "static-tools.json")
            with open(scan_file, "w", encoding="utf-8") as fh:
                json.dump(_config_to_static_tools(data), fh)
            flag = "--tools"
        else:
            scan_file = src_path
            flag = f"--{kind}"
        return [exe, "--analyzers", "yara,schema", "--raw", "--output", self._out, "static", flag, scan_file]

    def parse(self, result, workdir):
        if os.path.isfile(self._out):
            with open(self._out, encoding="utf-8", errors="replace") as fh:
                raw = json.load(fh)
        else:
            text = result.stdout or ""
            pos = min((p for p in (text.find("["), text.find("{")) if p >= 0), default=-1)
            if pos < 0:
                self._errored += 1
                return []
            raw, _ = json.JSONDecoder().raw_decode(text[pos:])

        items = raw.get("scan_results", []) if isinstance(raw, dict) else (raw if isinstance(raw, list) else [])
        findings = []
        for item in items:
            if not isinstance(item, dict):
                continue
            status = str(item.get("status") or "").lower()
            if status in ("error", "failed"):
                self._errored += 1
            entity = str(item.get("tool_name") or item.get("prompt_name") or item.get("resource_name")
                         or item.get("resource_uri") or "mcp-item")
            line = _find_line(self._src_path, entity)
            by_analyzer = item.get("findings") or {}
            if not isinstance(by_analyzer, dict):
                continue
            for analyzer_name, info in by_analyzer.items():
                if not isinstance(info, dict):
                    continue
                sev_raw = str(info.get("severity") or "").strip().upper()
                total = int(info.get("total_findings") or 0)
                if sev_raw in ("", "SAFE", "UNKNOWN") and total == 0:
                    continue
                threats = [str(t) for t in (info.get("threat_names") or []) if t and str(t).upper() != "UNKNOWN"]
                summary = str(info.get("threat_summary") or "Suspicious MCP pattern detected").strip()
                label = ", ".join(threats) if threats else summary
                slug = re.sub(r"[^a-z0-9]+", "-", f"{analyzer_name}-{threats[0] if threats else 'finding'}".lower()).strip("-")
                findings.append(self.finding(
                    f"MCP {entity}: {label}"[:160],
                    severity_from(sev_raw, Severity.MEDIUM),
                    description=f"[{analyzer_name}] {summary}" + (f" (threats: {', '.join(threats)})" if threats else ""),
                    file=self._src_path,
                    line=line,
                    evidence=(item.get("tool_description") or item.get("prompt_description") or summary)[:300],
                    remediation="Review this MCP server/tool definition for prompt injection, hidden instructions, unsafe shell commands, or suspicious external schema references before enabling it.",
                    references=["https://github.com/cisco-ai-defense/mcp-scanner"],
                    rule_id=f"mcp-scanner.{slug or 'issue'}",
                ))
        return findings
