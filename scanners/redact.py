"""Centralized secret redaction for findings, events, logs, and error messages.

Every scan credential (auth headers, bearer tokens, passwords) and URL userinfo
is scrubbed before reaching findings, WebSocket events, SQLite history, or exports.
"""

import re
from typing import Iterable

from scanners.data_types import Finding

_USERINFO = re.compile(r"(?<=://)[^/@\s]+@")
_FINDING_FIELDS = ("evidence", "description", "location", "endpoint", "title", "type")


def scrub(text: str, secrets: Iterable[str] = ()) -> str:
    """Remove credential values and URL user:password parts from text."""
    if not text:
        return text
    for sec in secrets:
        if sec:
            text = text.replace(sec, "***")
    return _USERINFO.sub("***@", text)


def scrub_finding(finding: Finding, secrets: Iterable[str] = ()) -> Finding:
    """Scrub secrets and URL userinfo from all user-visible text fields on a Finding in place."""
    sec_list = [s for s in secrets if s]
    for attr in _FINDING_FIELDS:
        val = getattr(finding, attr, None)
        if isinstance(val, str) and val:
            setattr(finding, attr, scrub(val, sec_list))
    return finding


def scrub_finding_dict(data: dict, secrets: Iterable[str] = ()) -> dict:
    """Return a shallow copy of a serialized Finding dict with text fields scrubbed."""
    sec_list = [s for s in secrets if s]
    out = dict(data)
    for key in _FINDING_FIELDS:
        val = out.get(key)
        if isinstance(val, str) and val:
            out[key] = scrub(val, sec_list)
    return out
