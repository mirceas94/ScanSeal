"""httpx (ProjectDiscovery): one request that fingerprints web server and technologies.
Passive-level (single GET), so it also runs in Quick. Reads `-json` output from the work dir."""

import json
import os
import re
from typing import Iterable, List

from tools.adapters import register
from tools.adapters.fingerprint import FingerprintAdapter

MAX_TECH_TAGS = 15
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
_SAFE_RAW_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._+/:-]{0,60}$")
_VERSION_SUFFIX = re.compile(r"[:/]\s*\d[\w.-]*$")

# Curated httpx technology/webserver -> Nuclei tag normalization table.
_TECH_MAP = {
    "nginx": "nginx",
    "openresty": "openresty",
    "apache": "apache",
    "apache http server": "apache",
    "httpd": "apache",
    "apache tomcat": "tomcat",
    "tomcat": "tomcat",
    "microsoft-iis": "iis",
    "microsoft iis": "iis",
    "iis": "iis",
    "asp.net": "aspnet",
    "aspnet": "aspnet",
    "wordpress": "wordpress",
    "woocommerce": "woocommerce",
    "drupal": "drupal",
    "joomla": "joomla",
    "joomla!": "joomla",
    "magento": "magento",
    "shopify": "shopify",
    "spring": "spring",
    "spring boot": "springboot",
    "springboot": "springboot",
    "express": "express",
    "next.js": "nextjs",
    "nextjs": "nextjs",
    "nuxt.js": "nuxtjs",
    "nuxtjs": "nuxtjs",
    "node.js": "nodejs",
    "nodejs": "nodejs",
    "vue.js": "vuejs",
    "vuejs": "vuejs",
    "react": "react",
    "angular": "angular",
    "angularjs": "angularjs",
    "svelte": "svelte",
    "graphql": "graphql",
    "php": "php",
    "laravel": "laravel",
    "symfony": "symfony",
    "codeigniter": "codeigniter",
    "django": "django",
    "flask": "flask",
    "fastapi": "fastapi",
    "ruby on rails": "rails",
    "rails": "rails",
    "jenkins": "jenkins",
    "gitlab": "gitlab",
    "grafana": "grafana",
    "kibana": "kibana",
    "elasticsearch": "elasticsearch",
    "keycloak": "keycloak",
    "strapi": "strapi",
    "supabase": "supabase",
    "caddy": "caddy",
    "traefik": "traefik",
    "envoy": "envoy",
    "haproxy": "haproxy",
    "jetty": "jetty",
    "cloudflare": "cloudflare",
    "gunicorn": "gunicorn",
    "uvicorn": "uvicorn",
    "werkzeug": "werkzeug",
    "python": "python",
    "java": "java",
    "golang": "golang",
    "go": "golang",
    "redis": "redis",
    "mongodb": "mongodb",
    "postgresql": "postgresql",
    "mysql": "mysql",
    "swagger": "swagger",
    "openapi": "openapi",
    "astro": "astro",
    "sveltekit": "sveltekit",
    "remix": "remix",
    "vite": "vite",
    "phoenix": "phoenix",
    "elixir": "elixir",
    "hasura": "hasura",
    "kong": "kong",
    "minio": "minio",
    "prometheus": "prometheus",
    "harbor": "harbor",
    "argocd": "argocd",
    "argo cd": "argocd",
    "vault": "vault",
    "hashicorp vault": "vault",
    "consul": "consul",
    "ghost": "ghost",
    "hugo": "hugo",
    "directus": "directus",
    "pocketbase": "pocketbase",
    "appwrite": "appwrite",
    "auth0": "auth0",
    "okta": "okta",
    "clerk": "clerk",
    "nextcloud": "nextcloud",
    "owncloud": "owncloud",
    "gitea": "gitea",
    "gogs": "gogs",
    "sonarqube": "sonarqube",
    "nexus": "nexus",
    "artifactory": "artifactory",
    "portainer": "portainer",
    "rancher": "rancher",
    "phpmyadmin": "phpmyadmin",
    "adminer": "adminer",
    "pgadmin": "pgadmin",
    "metabase": "metabase",
    "superset": "superset",
    "airflow": "airflow",
    "prefect": "prefect",
    "n8n": "n8n",
    "meilisearch": "meilisearch",
    "opensearch": "opensearch",
    "solr": "solr",
    "rabbitmq": "rabbitmq",
    "kafka": "kafka",
    "weblogic": "weblogic",
    "websphere": "websphere",
    "jboss": "jboss",
    "wildfly": "wildfly",
    "glassfish": "glassfish",
    "coldfusion": "coldfusion",
    "adobe coldfusion": "coldfusion",
    "sharepoint": "sharepoint",
    "exchange": "exchange",
    "citrix": "citrix",
    "fortinet": "fortinet",
    "palo alto": "palo-alto",
    "palo alto networks": "palo-alto",
    "cisco": "cisco",
    "f5": "f5",
    "big-ip": "big-ip",
    "f5 big-ip": "big-ip",
    "varnish": "varnish",
    "fastly": "fastly",
    "akamai": "akamai",
    "aws": "aws",
    "amazon web services": "aws",
    "amazon s3": "s3",
    "s3": "s3",
    "vercel": "vercel",
    "netlify": "netlify",
    "heroku": "heroku",
    "render": "render",
    "fly.io": "flyio",
    "spring-boot": "springboot",
    "asp.net core": "aspnet",
    "dotnet": "dotnet",
    ".net": "dotnet",
    ".net core": "dotnet",
}


def normalize_tech_tags(raw_items: Iterable[str], limit: int = MAX_TECH_TAGS) -> List[str]:
    """Normalize httpx tech/webserver strings into safe Nuclei tag names."""
    tags: List[str] = []
    seen = set()
    for raw in raw_items or ():
        s = str(raw or "").strip()
        if not s or s.startswith("-"):
            continue
        # Reject any metacharacters or suspicious strings outright
        if not _SAFE_RAW_RE.match(s):
            # Allow known labels ending with '!' like "Joomla!"
            if s.lower().rstrip("!") not in _TECH_MAP:
                continue
        # Split compound webserver headers like "Apache/2.4.57 Python/3.11.9" only when '/' is present
        candidates = s.split() if ("/" in s and " " in s) else [s]
        for cand in candidates:
            base = _VERSION_SUFFIX.sub("", cand).strip()
            if not base or base.startswith("-"):
                continue
            low = base.lower()
            mapped = _TECH_MAP.get(low)
            if mapped is None:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 _-]{1,30}", base):
                    continue
                mapped = re.sub(r"[\s_]+", "-", low).strip("-")
            if _TAG_RE.match(mapped) and mapped not in seen:
                seen.add(mapped)
                tags.append(mapped)
                if len(tags) >= limit:
                    return tags
    return tags


@register
class HttpxAdapter(FingerprintAdapter):
    name = "httpx"
    uses_header_auth = True

    def build_cmd(self, exe, target, workdir):
        self._out = os.path.join(workdir, "httpx.jsonl")
        cmd = [exe, "-u", target, "-td", "-title", "-server", "-json", "-silent", "-nc", "-duc",
               "-timeout", "5", "-retries", "0", "-o", self._out]
        header = self._auth_header()
        if header:
            cfg_path = os.path.join(workdir, "httpx-auth.yaml")
            with open(cfg_path, "w", encoding="utf-8") as fh:
                fh.write(f"header:\n  - {json.dumps(header, ensure_ascii=False)}\n")
            cmd += ["-config", cfg_path]
        return cmd

    def parse(self, result, workdir):
        if not os.path.exists(self._out):
            return []
        findings = []
        raw_detected = []
        with open(self._out, encoding="utf-8") as fh:
            for line in fh:
                if not line.strip():
                    continue
                d = json.loads(line)
                if d.get("failed"):
                    continue
                raw_tech = list(d.get("tech") or [])
                techs = [t.replace(":", " ") for t in raw_tech]
                raw_detected.extend(raw_tech)
                if d.get("webserver"):
                    techs.append(d["webserver"])
                    raw_detected.append(d["webserver"])
                f = self.tech_finding(d["url"], techs)
                if f:
                    findings.append(f)
        if self.config is not None and hasattr(self.config, "detected_tech"):
            tags = normalize_tech_tags(raw_detected)
            self.config.detected_tech = tags
            if self.ctx and hasattr(self.ctx, "log"):
                if tags:
                    self.ctx.log(f"Detected technologies: {', '.join(tags)}", tool="httpx")
                else:
                    self.ctx.log("No known technology tags fingerprinted", tool="httpx")
        return findings
