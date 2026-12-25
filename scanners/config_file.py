"""Repo-local `.scanseal.toml` configuration loader (zero external dependencies, Python 3.11+ stdlib `tomllib`).

Security model (untrusted repository input — applies to local folders AND cloned GitHub repos):
- Maximum file size: 64 KB (65,536 bytes).
- Symlink containment: when loaded from a source folder, the resolved path must remain inside that folder.
- Strict allowlist of keys and value types: unknown keys and security-sensitive fields
  (`authorized`, `auth`, `target_url`, `repo_url`, `api_spec`, `graphql_url`) are rejected.
- Never sets `authorized = True` or supplies credentials.
- Precedence: Explicit CLI flags / UI selections > `.scanseal.toml` > profile defaults.
"""

import os
import tomllib
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set

from scanners.data_types import Severity
from scanners.exclude import merge_exclude_paths
from scanners.scan_config import PROFILES, SWITCHABLE_WIRED, ScanConfig

CONFIG_FILENAME = ".scanseal.toml"
MAX_CONFIG_BYTES = 65_536
MAX_SCOPE_ENTRIES = 50
MAX_EXCLUDE_PATTERNS = 100

FAIL_ON_VALUES = frozenset([s.value.lower() for s in Severity] + ["none"])
ALLOWED_KEYS = frozenset({"version", "profile", "fail_on", "licenses", "scope", "exclude_paths", "tools"})
FORBIDDEN_HINT = frozenset({"authorized", "auth", "target_url", "repo_url", "api_spec", "graphql_url"})


class ConfigFileError(ValueError):
    """Raised when `.scanseal.toml` is invalid, oversized, escapes the repo root, or uses disallowed fields."""

    def __init__(self, message: str):
        super().__init__(message)
        self.user_message = message


@dataclass
class RepoConfig:
    path: str = ""
    version: int = 1
    profile: Optional[str] = None
    fail_on: Optional[str] = None
    licenses: Optional[bool] = None
    scope: Optional[List[str]] = None
    exclude_paths: Optional[List[str]] = None
    tools: Dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict:
        out: dict = {"version": self.version}
        if self.profile is not None:
            out["profile"] = self.profile
        if self.fail_on is not None:
            out["fail_on"] = self.fail_on
        if self.licenses is not None:
            out["licenses"] = self.licenses
        if self.scope is not None:
            out["scope"] = list(self.scope)
        if self.exclude_paths is not None:
            out["exclude_paths"] = list(self.exclude_paths)
        if self.tools:
            out["tools"] = dict(self.tools)
        return out


def _is_within(root_dir: str, candidate: str) -> bool:
    root_real = os.path.realpath(root_dir)
    cand_real = os.path.realpath(candidate)
    try:
        return os.path.commonpath([root_real, cand_real]) == root_real
    except ValueError:
        return False  # different Windows drives


def _parse_and_validate(raw: bytes, path: str) -> RepoConfig:
    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigFileError(f"{CONFIG_FILENAME} exceeds the maximum size of {MAX_CONFIG_BYTES} bytes (64 KB).")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ConfigFileError(f"{CONFIG_FILENAME} is not valid UTF-8.") from e
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigFileError(f"Invalid TOML syntax in {CONFIG_FILENAME}.") from e
    if not isinstance(data, dict):
        raise ConfigFileError(f"{CONFIG_FILENAME} must contain a TOML table.")

    unknown = sorted(set(data.keys()) - ALLOWED_KEYS)
    if unknown:
        forbidden = [k for k in unknown if k in FORBIDDEN_HINT]
        if forbidden:
            raise ConfigFileError(
                f"Disallowed key(s) in {CONFIG_FILENAME}: {', '.join(forbidden)} "
                "(repo config cannot set authorization, credentials, or targets)."
            )
        raise ConfigFileError(f"Unknown key(s) in {CONFIG_FILENAME}: {', '.join(unknown)}.")

    version = 1
    if "version" in data:
        v = data["version"]
        if isinstance(v, bool) or not isinstance(v, int) or v != 1:
            raise ConfigFileError(f"{CONFIG_FILENAME}: 'version' must be integer 1.")
        version = v

    profile: Optional[str] = None
    if "profile" in data:
        p = data["profile"]
        if not isinstance(p, str) or p not in PROFILES:
            raise ConfigFileError(
                f"{CONFIG_FILENAME}: 'profile' must be one of {', '.join(PROFILES)}."
            )
        profile = p

    fail_on: Optional[str] = None
    if "fail_on" in data:
        fo = data["fail_on"]
        if not isinstance(fo, str) or fo.lower() not in FAIL_ON_VALUES:
            raise ConfigFileError(
                f"{CONFIG_FILENAME}: 'fail_on' must be one of {', '.join(sorted(FAIL_ON_VALUES))}."
            )
        fail_on = fo.lower()

    licenses: Optional[bool] = None
    if "licenses" in data:
        lic = data["licenses"]
        if not isinstance(lic, bool):
            raise ConfigFileError(f"{CONFIG_FILENAME}: 'licenses' must be a boolean.")
        licenses = lic

    scope: Optional[List[str]] = None
    if "scope" in data:
        sc = data["scope"]
        if not isinstance(sc, list) or len(sc) > MAX_SCOPE_ENTRIES:
            raise ConfigFileError(f"{CONFIG_FILENAME}: 'scope' must be a list of up to {MAX_SCOPE_ENTRIES} hosts.")
        cleaned_scope: List[str] = []
        for item in sc:
            if not isinstance(item, str):
                raise ConfigFileError(f"{CONFIG_FILENAME}: every 'scope' entry must be a string.")
            s = item.strip()
            if not s or any(c.isspace() or ord(c) < 32 for c in s) or s.startswith("-"):
                raise ConfigFileError(f"{CONFIG_FILENAME}: invalid scope entry {item!r}.")
            cleaned_scope.append(s)
        scope = cleaned_scope

    exclude_paths: Optional[List[str]] = None
    if "exclude_paths" in data:
        ex = data["exclude_paths"]
        if not isinstance(ex, list) or len(ex) > MAX_EXCLUDE_PATTERNS:
            raise ConfigFileError(
                f"{CONFIG_FILENAME}: 'exclude_paths' must be a list of up to {MAX_EXCLUDE_PATTERNS} patterns."
            )
        cleaned_ex: List[str] = []
        for item in ex:
            if not isinstance(item, str):
                raise ConfigFileError(f"{CONFIG_FILENAME}: every 'exclude_paths' entry must be a string.")
            p_str = item.strip()
            if not p_str or p_str.startswith("-") or "\x00" in p_str or any(ord(c) < 32 for c in p_str):
                raise ConfigFileError(f"{CONFIG_FILENAME}: invalid exclude_paths pattern {item!r}.")
            cleaned_ex.append(p_str)
        exclude_paths = cleaned_ex

    tools: Dict[str, bool] = {}
    if "tools" in data:
        tmap = data["tools"]
        if not isinstance(tmap, dict):
            raise ConfigFileError(f"{CONFIG_FILENAME}: '[tools]' must be a table of tool = true/false.")
        from tools.adapters import ADAPTERS
        from tools.registry import BY_NAME
        for name, val in tmap.items():
            if not isinstance(name, str) or name not in BY_NAME:
                raise ConfigFileError(f"{CONFIG_FILENAME}: unknown tool {name!r} in [tools].")
            if name not in SWITCHABLE_WIRED and name not in ADAPTERS:
                raise ConfigFileError(f"{CONFIG_FILENAME}: tool {name!r} cannot be switched on/off.")
            if not isinstance(val, bool):
                raise ConfigFileError(f"{CONFIG_FILENAME}: tools.{name} must be a boolean.")
            tools[name] = val

    return RepoConfig(
        path=path,
        version=version,
        profile=profile,
        fail_on=fail_on,
        licenses=licenses,
        scope=scope,
        exclude_paths=exclude_paths,
        tools=tools,
    )


def load_config_file(path: str, *, source_root: Optional[str] = None) -> RepoConfig:
    """Load and validate a `.scanseal.toml` file.

    If `source_root` is provided, rejects symlinks or paths resolving outside `source_root`.
    """
    if not path or "\x00" in path:
        raise ConfigFileError("Config path is empty or invalid.")
    real_path = os.path.realpath(path)
    if source_root is not None:
        root_real = os.path.realpath(source_root)
        prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
        if not (real_path.startswith(prefix) and _is_within(root_real, real_path)):
            raise ConfigFileError(f"{CONFIG_FILENAME} points outside the source folder and was refused.")
    if not os.path.isfile(real_path):
        raise ConfigFileError(f"Config file not found: {CONFIG_FILENAME}")
    try:
        with open(real_path, "rb") as fh:
            raw = fh.read(MAX_CONFIG_BYTES + 1)
    except OSError as e:
        raise ConfigFileError(f"Could not read {CONFIG_FILENAME}.") from e
    return _parse_and_validate(raw, real_path)


def discover_config(source_dir: str) -> Optional[RepoConfig]:
    """Look for `<source_dir>/.scanseal.toml`. Returns None if absent; raises ConfigFileError if invalid."""
    if not source_dir or "\x00" in source_dir:
        return None
    root_real = os.path.realpath(source_dir)
    candidate = os.path.normpath(os.path.join(root_real, CONFIG_FILENAME))
    prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
    if not candidate.startswith(prefix):
        return None
    # Check both exists and islink so a broken/escaping symlink is explicitly caught and refused
    if not os.path.exists(candidate) and not os.path.islink(candidate):
        return None
    return load_config_file(candidate, source_root=root_real)


def apply_repo_config(
    config: ScanConfig,
    repo_cfg: RepoConfig,
    *,
    explicit_fields: Optional[Set[str]] = None,
    explicit_tools: Optional[Dict[str, bool]] = None,
) -> None:
    """Apply `repo_cfg` onto `config` in place, letting explicit CLI/UI choices win."""
    explicit = set(explicit_fields or ())
    if repo_cfg.profile is not None and "profile" not in explicit:
        config.profile = repo_cfg.profile
    if repo_cfg.licenses is not None and "licenses" not in explicit:
        config.licenses = repo_cfg.licenses
    if repo_cfg.scope is not None and "scope" not in explicit:
        config.scope = list(repo_cfg.scope)
    if repo_cfg.exclude_paths:
        config.exclude_paths = merge_exclude_paths(config.exclude_paths, repo_cfg.exclude_paths)
    if repo_cfg.tools:
        merged = dict(repo_cfg.tools)
        merged.update(explicit_tools or config.tools)
        config.tools = merged
