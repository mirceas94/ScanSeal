"""
Scan configuration and profiles
===============================

One ScanConfig describes a scan: what to scan (web target and/or source folder),
how hard (profile), and which phases run. Profiles map to concrete tool settings.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional

PHASES = ("network", "sast", "dependency", "dast")

# profile -> tool settings. Quick stays fast & passive; Standard is the balanced release gate; Deep adds exhaustive/recursive tools.
PROFILE_RANK: Dict[str, int] = {"quick": 0, "standard": 1, "deep": 2}
PROFILES: Dict[str, dict] = {
    "quick":    {"zap_depth": "shallow", "zap_timeout": 300,  "nmap": False, "zap_ajax_minutes": 0,
                 "label": "Quick - fast passive check: headers, TLS, DNS, Semgrep, Gitleaks, Trivy & passive ZAP (~1-3 min)"},
    "standard": {"zap_depth": "medium",  "zap_timeout": 1800,  "nmap": True,  "zap_ajax_minutes": 3,
                 "label": "Standard - release gate: adds Nmap, WAF check, Checkov, TruffleHog, Grype, ZAP active, Katana, Nuclei & ffuf (~5-60 min)"},
    "deep":     {"zap_depth": "deep",    "zap_timeout": 3600, "nmap": True,  "zap_ajax_minutes": 10,
                 "label": "Deep - exhaustive audit: adds recursive feroxbuster, deep Dalfox XSS fuzzing & extended ZAP/Nuclei (~20-60 min)"},
}


DEFAULT_LOGOUT_REGEX = r"(?i).*(log-?out|sign-?out|log-?off).*"


@dataclass
class AuthConfig:
    """Authenticated ZAP scan. Either a header (e.g. 'Authorization: Bearer ...') added to every request to
    the target, or a login form ZAP submits itself. Secrets never appear in repr/logs and are redacted from
    findings. Validated by scanners.auth_gate.validate_auth."""
    header: str = field(default="", repr=False)          # "Name: value"
    login_url: str = ""                                  # form auth: the URL the login form POSTs to
    username: str = ""
    password: str = field(default="", repr=False)
    username_field: str = "username"
    password_field: str = "password"
    logged_in_regex: str = ""                            # required with a login form: proves the login worked
    check_url: str = ""                                  # page that shows the indicator when logged in (default: target)
    logged_out_regex: str = ""                           # how ZAP spots a lost session (default: redirect to the login path)
    logout_regex: str = DEFAULT_LOGOUT_REGEX             # URLs the spider and active scan must not request

    @property
    def enabled(self) -> bool:
        return bool(self.header or self.login_url)

    def secrets(self):
        """Values to redact from anything the scan produces."""
        value = self.header.split(":", 1)[1].strip() if ":" in self.header else ""
        token = value.split()[-1] if value else ""   # "Bearer abc": the bare token can be echoed on its own
        return [s for s in dict.fromkeys((value, token, self.password)) if s and len(s) >= 4]


# Built-in (wired) tools that honour ScanConfig.tools; all adapter tools do too.
SWITCHABLE_WIRED = {"nmap", "zap"}


@dataclass
class ScanConfig:
    target_url: str = ""                 # http(s) URL for network + DAST phases
    source_path: str = ""                # folder for SAST + dependency phases
    profile: str = "standard"
    phases: Dict[str, bool] = field(default_factory=dict)   # per-phase override, e.g. {"dast": False}
    authorized: bool = False             # user confirmed they own / may test the target (see auth_gate)
    scope: List[str] = field(default_factory=list)          # allowed hosts: "example.com", "*.example.com"
    tools: Dict[str, bool] = field(default_factory=dict)    # per-tool override (registry names), e.g. {"nuclei": False}
    api_spec: str = ""                   # OpenAPI definition for ZAP: http(s) URL on the target host, or a local file
    graphql_url: str = ""                # GraphQL endpoint on the target host; ZAP imports its schema by introspection
    auth: AuthConfig = field(default_factory=AuthConfig)    # authenticated ZAP scan (header or login form)
    repo_url: str = ""                   # https://github.com/<owner>/<repo>: cloned for the scan, then deleted (scanners.repo)
    shallow: bool = False                # repo only: latest commit, skips the history (older leaked secrets stay hidden)
    licenses: bool = False               # Trivy license notes (Low/Info, never a vulnerability); off unless switched on
    project_id: Optional[int] = None     # saved project (scan preset) this scan belongs to
    exclude_paths: List[str] = field(default_factory=list)      # repo-relative glob patterns filtered from source findings
    timeout_multiplier: Optional[float] = None                   # user setting: multiply each tool's base timeout
    tool_timeouts: Dict[str, int] = field(default_factory=dict)  # per-tool timeout overrides in seconds
    crawled: List[str] = field(default_factory=list, init=False, repr=False, compare=False)   # set by Katana during the scan, read by Dalfox, SQLMap, Nuclei
    detected_tech: List[str] = field(default_factory=list, init=False, repr=False, compare=False)  # set by httpx (network), read by Nuclei (Standard)

    def __post_init__(self):
        from tools.registry import BY_NAME
        if self.profile not in PROFILES:
            raise ValueError(f"Unknown profile '{self.profile}'. Choose from {', '.join(PROFILES)}")
        unknown = set(self.phases) - set(PHASES)
        if unknown:
            raise ValueError(f"Unknown phase(s): {', '.join(sorted(unknown))}")
        unknown = set(self.tools) - set(BY_NAME)
        if unknown:
            raise ValueError(f"Unknown tool(s): {', '.join(sorted(unknown))}")
        from tools.adapters import ADAPTERS  # adapter tools are always switchable
        fixed = {n for n in self.tools if BY_NAME[n].wired and n not in SWITCHABLE_WIRED and n not in ADAPTERS}
        if fixed:  # better an error than a toggle that is silently ignored
            raise ValueError(f"Tool(s) cannot be switched on/off yet: {', '.join(sorted(fixed))}")

    def tool_enabled(self, name: str) -> bool:
        """Explicit toggle wins; otherwise check profile tier (active tools off in Quick; adapter default_on & min_profile honoured)."""
        from tools.adapters import ADAPTERS
        from tools.registry import BY_NAME
        if name in self.tools:
            return self.tools[name]
        if BY_NAME[name].active and self.profile == "quick":
            return False
        ad = ADAPTERS.get(name)
        if ad is not None:
            if not ad.default_on:
                return False
            if PROFILE_RANK[self.profile] < PROFILE_RANK.get(ad.min_profile, 0):
                return False
        return True

    @property
    def settings(self) -> dict:
        return PROFILES[self.profile]

    def phase_enabled(self, name: str) -> bool:
        return self.phases.get(name, True)
