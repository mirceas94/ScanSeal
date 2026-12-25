"""Persistent user settings for timeouts and path exclusions (v0.5.0 §4.4).

Stored as JSON at ``~/.scanseal/settings.json`` (see
:data:`DEFAULT_SETTINGS_PATH`). ``load`` is deliberately forgiving: missing,
corrupt or malformed files fall back to defaults or sanitized values so a bad
file never prevents the app from starting. ``save`` is strict and atomic.
"""

from __future__ import annotations

import json
import math
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from scanners.exclude import MAX_EXCLUDE_PATTERNS, validate_exclude_paths
from tools.registry import BY_NAME

DEFAULT_SETTINGS_PATH = Path.home() / ".scanseal" / "settings.json"

DEFAULT_TIMEOUT_MULTIPLIER = 1.0
MIN_TIMEOUT_MULTIPLIER = 0.5
MAX_TIMEOUT_MULTIPLIER = 4.0
MIN_TOOL_TIMEOUT = 90
MAX_TOOL_TIMEOUT = 7200

PHASE_TOOL_NAMES = frozenset({"dast", "sast", "network", "dependency"})
VALID_TOOL_NAMES = frozenset(BY_NAME) | PHASE_TOOL_NAMES
ALLOWED_KEYS = frozenset({"timeout_multiplier", "tool_timeouts", "exclude_paths"})


class SettingsError(ValueError):
    """Raised when settings fail strict validation on save."""


def default_settings() -> dict:
    """Return a fresh copy of the default settings dictionary."""
    return {
        "timeout_multiplier": DEFAULT_TIMEOUT_MULTIPLIER,
        "tool_timeouts": {},
        "exclude_paths": [],
    }


def _valid_number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return number


def _clamp_multiplier(value: float) -> float:
    return max(MIN_TIMEOUT_MULTIPLIER, min(MAX_TIMEOUT_MULTIPLIER, value))


def _clamp_tool_timeout(value: float) -> int:
    return int(max(MIN_TOOL_TIMEOUT, min(MAX_TOOL_TIMEOUT, value)))


def _sanitize_loaded(data: dict) -> dict:
    """Best-effort cleanup of a loaded settings object; never raises."""
    out = default_settings()
    if not isinstance(data, dict):
        return out

    multiplier = _valid_number(data.get("timeout_multiplier", DEFAULT_TIMEOUT_MULTIPLIER))
    if multiplier is not None:
        out["timeout_multiplier"] = _clamp_multiplier(multiplier)

    raw_timeouts = data.get("tool_timeouts", {})
    if isinstance(raw_timeouts, dict):
        clean_timeouts: Dict[str, int] = {}
        for name, value in raw_timeouts.items():
            if not isinstance(name, str) or name not in VALID_TOOL_NAMES:
                continue
            number = _valid_number(value)
            if number is None:
                continue
            clean_timeouts[name] = _clamp_tool_timeout(number)
        out["tool_timeouts"] = clean_timeouts

    raw_excludes = data.get("exclude_paths", [])
    if isinstance(raw_excludes, list):
        clean_excludes = []
        for item in raw_excludes:
            try:
                normalized = validate_exclude_paths([item])[0]
            except (ValueError, TypeError):
                continue
            clean_excludes.append(normalized)
            if len(clean_excludes) >= MAX_EXCLUDE_PATTERNS:
                break
        out["exclude_paths"] = clean_excludes

    return out


def _validate_for_save(data: Any) -> dict:
    """Strictly validate settings for persistence; raise SettingsError on any issue."""
    if not isinstance(data, dict):
        raise SettingsError("Settings must be a JSON object.")

    unknown = []
    for key in data:
        if not isinstance(key, str) or key not in ALLOWED_KEYS:
            unknown.append(key)
    if unknown:
        names = ", ".join(sorted(str(k) for k in unknown))
        raise SettingsError(f"Unknown setting(s): {names}")

    normalized = default_settings()

    if "timeout_multiplier" in data:
        raw_mult = data["timeout_multiplier"]
        multiplier = _valid_number(raw_mult)
        if multiplier is None:
            raise SettingsError("timeout_multiplier must be a finite number.")
        if multiplier < MIN_TIMEOUT_MULTIPLIER or multiplier > MAX_TIMEOUT_MULTIPLIER:
            raise SettingsError(
                f"timeout_multiplier must be between {MIN_TIMEOUT_MULTIPLIER} and {MAX_TIMEOUT_MULTIPLIER}."
            )
        normalized["timeout_multiplier"] = multiplier

    if "tool_timeouts" in data:
        raw_timeouts = data["tool_timeouts"]
        if not isinstance(raw_timeouts, dict):
            raise SettingsError("tool_timeouts must be an object mapping tool names to seconds.")
        clean_timeouts: Dict[str, int] = {}
        for name, value in raw_timeouts.items():
            if not isinstance(name, str) or name not in VALID_TOOL_NAMES:
                raise SettingsError(f"Unknown tool name in tool_timeouts: {name!r}.")
            if isinstance(value, bool) or not isinstance(value, int):
                raise SettingsError(f"tool_timeouts[{name!r}] must be an integer number of seconds.")
            if value < MIN_TOOL_TIMEOUT or value > MAX_TOOL_TIMEOUT:
                raise SettingsError(
                    f"tool_timeouts[{name!r}] must be between {MIN_TOOL_TIMEOUT} and {MAX_TOOL_TIMEOUT} seconds."
                )
            clean_timeouts[name] = int(value)
        normalized["tool_timeouts"] = clean_timeouts

    if "exclude_paths" in data:
        raw_excludes = data["exclude_paths"]
        if not isinstance(raw_excludes, list):
            raise SettingsError("exclude_paths must be a list of glob patterns.")
        if len(raw_excludes) > MAX_EXCLUDE_PATTERNS:
            raise SettingsError(f"exclude_paths allows at most {MAX_EXCLUDE_PATTERNS} patterns.")
        try:
            clean_excludes = validate_exclude_paths(raw_excludes)
        except ValueError as exc:
            raise SettingsError(str(exc)) from exc
        normalized["exclude_paths"] = clean_excludes

    return normalized


class SettingsStore:
    """JSON-backed settings store with forgiving load and strict atomic save."""

    def __init__(self, path: Optional[Path] = None):
        self.path = Path(path) if path is not None else DEFAULT_SETTINGS_PATH

    def load(self) -> dict:
        try:
            raw = self.path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, UnicodeError, ValueError, TypeError):
            return default_settings()
        if not isinstance(data, dict):
            return default_settings()
        return _sanitize_loaded(data)

    def _write_atomic(self, payload: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=str(self.path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def save(self, data: dict) -> dict:
        normalized = _validate_for_save(data)
        self._write_atomic(normalized)
        return normalized

    def reset(self) -> dict:
        payload = default_settings()
        self._write_atomic(payload)
        return payload


def _config_value(config: Any, name: str, default: Any = None) -> Any:
    if config is None:
        return default
    if isinstance(config, dict):
        return config.get(name, default)
    return getattr(config, name, default)


def effective_timeout(config: Any, tool_name: str, base_timeout: float, settings: Optional[dict] = None) -> int:
    """Resolve the effective timeout in seconds for one tool.

    Precedence:
    1. ``config.tool_timeouts[tool_name]`` (explicit per-scan override).
    2. ``settings["tool_timeouts"][tool_name]`` (explicit settings dict passed in).
    3. ``base_timeout * multiplier`` where multiplier comes from
       ``config.timeout_multiplier`` if set, else ``settings["timeout_multiplier"]``,
       else 1.0.

    The result is always clamped to ``[MIN_TOOL_TIMEOUT, MAX_TOOL_TIMEOUT]``.
    This function never reads the user settings file on its own.
    """
    config_timeouts = _config_value(config, "tool_timeouts", None)
    if isinstance(config_timeouts, dict) and tool_name in config_timeouts:
        value = _valid_number(config_timeouts.get(tool_name))
        if value is not None:
            return _clamp_tool_timeout(value)

    if isinstance(settings, dict):
        settings_timeouts = settings.get("tool_timeouts")
        if isinstance(settings_timeouts, dict) and tool_name in settings_timeouts:
            value = _valid_number(settings_timeouts.get(tool_name))
            if value is not None:
                return _clamp_tool_timeout(value)

    multiplier = _valid_number(_config_value(config, "timeout_multiplier", None))
    if multiplier is None and isinstance(settings, dict):
        multiplier = _valid_number(settings.get("timeout_multiplier"))
    if multiplier is None:
        multiplier = DEFAULT_TIMEOUT_MULTIPLIER

    base = _valid_number(base_timeout)
    if base is None:
        base = float(MIN_TOOL_TIMEOUT)
    return _clamp_tool_timeout(round(base * multiplier))
