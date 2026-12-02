"""
Tool adapters (Phase 2). Each module defines one ToolAdapter subclass decorated with
@register; import the module below so it is registered.
"""

from typing import Dict, List, Type

from tools.adapters.base import MultiJobAdapter, ToolAdapter, ToolError, severity_from

ADAPTERS: Dict[str, Type[ToolAdapter]] = {}


def register(cls: Type[ToolAdapter]) -> Type[ToolAdapter]:
    from tools.registry import BY_NAME
    if cls.name not in BY_NAME:
        raise ValueError(f"adapter {cls.__name__}: '{cls.name}' is not in tools/registry.py")
    ADAPTERS[cls.name] = cls
    return cls


def adapters_for(phase: str, config) -> List[ToolAdapter]:
    """Fresh adapter instances for this phase that the config enables (installed or not:
    a missing tool still reports a 'missing' status)."""
    out = []
    for cls in ADAPTERS.values():
        a = cls(config)
        if a.phase == phase and a.enabled(config):
            out.append(a)
    return out


# Adapter modules (import order = run order inside a phase). Imported last: they import this package.
# katana is first: its crawl feeds the tools after it in the DAST phase
from tools.adapters import (katana, bandit, checkdmarc, checkov, dalfox, feroxbuster, ffuf, grype, guarddog, hadolint, httpx,  # noqa: E402,F401
                           mcp_scanner, nuclei, osv, schemathesis, shellcheck, skillspector, sqlmap, sslyze, trufflehog, wafw00f, zizmor)

__all__ = ["ADAPTERS", "MultiJobAdapter", "ToolAdapter", "ToolError", "adapters_for", "register", "severity_from"]
