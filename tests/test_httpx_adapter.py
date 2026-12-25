"""PR2 (4.0-PR2): httpx tech normalization and cross-phase detected_tech propagation."""
import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scanners.scan_config import ScanConfig
from tools.adapters.httpx import HttpxAdapter, normalize_tech_tags

URL = "http://127.0.0.1:8766"


def test_normalize_tech_tags_mapping_and_version_stripping():
    got = normalize_tech_tags([
        "Nginx:1.25.3",
        "ASP.NET",
        "Spring Boot:3.2.0",
        "Next.js",
        "WordPress:6.5.1",
        "Apache/2.4.57 Python/3.11.9",
        "Joomla!",
        "GraphQL",
        "Nginx:1.25.3",  # duplicate
    ])
    assert got == ["nginx", "aspnet", "springboot", "nextjs", "wordpress", "apache", "python", "joomla", "graphql"], got


def test_normalize_tech_tags_expanded_entries():
    got = normalize_tech_tags([
        "Astro", "SvelteKit", "Spring-Boot:3.2", "ASP.NET Core:8.0", ".NET",
        "Amazon Web Services", "Amazon S3", "Fly.io", "Argo CD", "Palo Alto", "F5", "Adobe ColdFusion",
    ])
    assert got == [
        "astro", "sveltekit", "springboot", "aspnet", "dotnet",
        "aws", "s3", "flyio", "argocd", "palo-alto", "f5", "coldfusion",
    ], got


def test_normalize_tech_tags_rejects_flags_and_metacharacters():
    bad = [
        "-tags",
        "--etags",
        "nginx;rm -rf /",
        "foo|bar",
        "a,b",
        "$(whoami)",
        "tech`id`",
        "bad'quote",
        'bad"quote',
        "x" * 40,
        "",
        "a",  # too short (<2 chars)
    ]
    assert normalize_tech_tags(bad) == []


def test_normalize_tech_tags_caps_at_15():
    raw = [f"tech{i:02d}" for i in range(30)]
    got = normalize_tech_tags(raw)
    assert len(got) == 15 and got[0] == "tech00" and got[-1] == "tech14"


def test_httpx_parse_populates_config_detected_tech():
    cfg = ScanConfig(target_url=URL)
    adapter = HttpxAdapter(cfg)
    payload = {
        "url": URL,
        "webserver": "nginx/1.24.0",
        "tech": ["WordPress:6.4", "PHP:8.2", "ASP.NET", "-evil-flag"],
        "failed": False,
    }
    with tempfile.TemporaryDirectory() as d:
        adapter.build_cmd("httpx", URL, d)
        with open(adapter._out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload) + "\n")
        findings = adapter.parse(subprocess.CompletedProcess([], 0, "", ""), d)
    assert len(findings) == 1
    assert cfg.detected_tech == ["wordpress", "php", "aspnet", "nginx"], cfg.detected_tech


def test_httpx_failed_entry_does_not_populate_detected_tech():
    cfg = ScanConfig(target_url=URL)
    adapter = HttpxAdapter(cfg)
    with tempfile.TemporaryDirectory() as d:
        adapter.build_cmd("httpx", URL, d)
        with open(adapter._out, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"url": URL, "tech": ["Nginx"], "failed": True}) + "\n")
        adapter.parse(subprocess.CompletedProcess([], 0, "", ""), d)
    assert cfg.detected_tech == []


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
    print("all ok")
