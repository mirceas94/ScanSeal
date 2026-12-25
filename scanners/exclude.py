"""Path exclusion engine shared by source scanners and tool adapters.

Two layers:
- Pattern validation/normalization (:func:`validate_exclude_paths`) used by the
  persistent settings store and repository-local ``.scanseal.toml`` handling.
- Matching (:func:`is_excluded`) using a small, linear-time glob compiler that
  understands POSIX-style paths, ``**`` recursive segments and directory
  patterns ending in ``/``.

The compiler is deliberately not ``fnmatch``: ``fnmatch`` treats ``**/foo``
differently at the repository root and cannot express segment boundaries.
"""

from __future__ import annotations

import os
import posixpath
import re
from functools import lru_cache
from typing import List, Optional, Pattern, Sequence, Tuple

MAX_EXCLUDE_PATTERNS = 100

_WINDOWS_DRIVE = re.compile(r"^[A-Za-z]:")


class _PatternError(ValueError):
    pass


def _normalize_pattern(raw) -> str:
    """Normalize and validate one exclude pattern; raise ValueError when invalid."""
    if not isinstance(raw, str):
        raise _PatternError(f"exclude pattern must be a string, got {type(raw).__name__}")
    if any(ord(c) < 32 or ord(c) == 127 for c in raw):
        raise _PatternError(f"exclude pattern contains control characters: {raw!r}")
    pattern = raw.strip()
    if not pattern:
        raise _PatternError("exclude pattern must not be empty")
    pattern = pattern.replace("\\", "/")
    while pattern.startswith("./"):
        pattern = pattern[2:]
    if not pattern:
        raise _PatternError(f"exclude pattern is empty after normalization: {raw!r}")
    if pattern.startswith("-"):
        raise _PatternError(f"exclude pattern must not start with '-': {raw!r}")
    if pattern.startswith("/") or _WINDOWS_DRIVE.match(pattern):
        raise _PatternError(f"exclude pattern must be relative: {raw!r}")
    if ".." in pattern.split("/"):
        raise _PatternError(f"exclude pattern must not contain '..': {raw!r}")
    return pattern


def validate_exclude_paths(patterns) -> List[str]:
    """Validate and normalize a sequence of exclude patterns.

    Strips whitespace, converts backslashes to ``/``, removes leading ``./`` and
    rejects empty strings, leading ``-``, control characters, absolute paths,
    ``..`` traversal and lists over :data:`MAX_EXCLUDE_PATTERNS` entries.
    """
    if patterns is None:
        return []
    if isinstance(patterns, (str, bytes)):
        raise _PatternError("exclude_paths must be a list of strings")
    try:
        items = list(patterns)
    except TypeError as exc:
        raise _PatternError("exclude_paths must be a list of strings") from exc
    if len(items) > MAX_EXCLUDE_PATTERNS:
        raise _PatternError(f"at most {MAX_EXCLUDE_PATTERNS} exclude patterns are allowed")
    return [_normalize_pattern(item) for item in items]


def merge_exclude_paths(*pattern_lists) -> List[str]:
    """Merge pattern lists in order, de-duplicating and capping at the maximum."""
    merged: List[str] = []
    seen = set()
    for patterns in pattern_lists:
        if not patterns:
            continue
        if isinstance(patterns, (str, bytes)):
            raise _PatternError("exclude_paths must be a list of strings")
        try:
            items = list(patterns)
        except TypeError as exc:
            raise _PatternError("exclude_paths must be a list of strings") from exc
        for raw in items:
            pattern = _normalize_pattern(raw)
            if pattern in seen:
                continue
            seen.add(pattern)
            merged.append(pattern)
            if len(merged) >= MAX_EXCLUDE_PATTERNS:
                return merged
    return merged


def to_rel_posix(path: str, source_root: str = "") -> str:
    """Convert a file path (absolute or relative, Windows or POSIX) to a clean
    repository-relative POSIX path with no leading ``./`` or ``/``."""
    if not path:
        return ""
    p = str(path).replace("\\", "/").strip()
    if not p:
        return ""
    root = str(source_root).replace("\\", "/").strip() if source_root else ""
    if root:
        root = root.rstrip("/")
        while root.startswith("./"):
            root = root[2:]
        root = root.rstrip("/")
        if root:
            cmp_p, cmp_root = p, root
            if os.name == "nt" or _WINDOWS_DRIVE.match(p) or _WINDOWS_DRIVE.match(root):
                cmp_p, cmp_root = p.lower(), root.lower()
            if cmp_p == cmp_root:
                return ""
            prefix = cmp_root + "/"
            if cmp_p.startswith(prefix):
                p = p[len(root) + 1:]
    while p.startswith("./"):
        p = p[2:]
    if _WINDOWS_DRIVE.match(p):
        p = p[2:].lstrip("/")
    p = p.lstrip("/")
    if not p:
        return ""
    p = posixpath.normpath(p)
    if p == ".":
        return ""
    return p


def _translate_segment(segment: str) -> str:
    """Compile one path segment (no ``/``) to a regex fragment in linear time."""
    out: List[str] = []
    i = 0
    n = len(segment)
    while i < n:
        ch = segment[i]
        if ch == "*":
            while i + 1 < n and segment[i + 1] == "*":
                i += 1
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            end = segment.find("]", i + 1)
            if end < 0:
                out.append(r"\[")
            else:
                inner = segment[i + 1:end]
                if inner.startswith("!") or inner.startswith("^"):
                    inner = "^" + inner[1:]
                inner = inner.replace("\\", "\\\\").replace("]", r"\]")
                if inner in ("", "^"):
                    out.append(re.escape(segment[i:end + 1]))
                else:
                    out.append(f"[{inner}]")
                i = end
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


@lru_cache(maxsize=512)
def _compile_pattern(pattern: str, case_sensitive: bool) -> Tuple[Pattern[str], bool]:
    """Return (compiled regex, basename_only) for a normalized pattern."""
    has_slash = "/" in pattern
    p = pattern
    if p.endswith("/"):
        p = p.rstrip("/")
        p = f"{p}/**" if p else "**"
    segments = [s for s in p.split("/") if s]
    collapsed: List[str] = []
    for seg in segments:
        if seg == "**" and collapsed and collapsed[-1] == "**":
            continue
        collapsed.append(seg)
    segments = collapsed

    rx = "^"
    first = True
    skip_sep = False
    for idx, seg in enumerate(segments):
        if seg == "**":
            if idx == len(segments) - 1:
                if first:
                    rx += ".*"
                else:
                    rx += "(?:/.*)?"
                first = False
                skip_sep = False
            else:
                if not first and not skip_sep:
                    rx += "/"
                rx += "(?:[^/]+/)*"
                first = False
                skip_sep = True
            continue
        if not first and not skip_sep:
            rx += "/"
        rx += _translate_segment(seg)
        first = False
        skip_sep = False
    rx += r"\Z"
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile(rx, flags), not has_slash


def is_excluded(
    path: str,
    patterns: Sequence[str],
    source_root: str = "",
    *,
    case_sensitive: Optional[bool] = None,
) -> bool:
    """True if ``path`` matches any exclude pattern.

    Patterns without ``/`` match the basename at any depth (``*.min.js``);
    patterns with ``/`` are rooted at the repository root. ``**`` matches zero
    or more path segments. Matching is case-insensitive on Windows by default.
    """
    if not patterns:
        return False
    rel = to_rel_posix(path, source_root)
    if not rel:
        return False
    if case_sensitive is None:
        case_sensitive = os.name != "nt"
    basename = rel.rsplit("/", 1)[-1]
    for raw in patterns:
        if not isinstance(raw, str):
            continue
        try:
            pattern = _normalize_pattern(raw)
        except ValueError:
            continue
        regex, basename_only = _compile_pattern(pattern, case_sensitive)
        target = basename if basename_only else rel
        if regex.match(target):
            return True
    return False


def semgrep_exclude_args(patterns: Sequence[str]) -> List[str]:
    """Build ``--exclude`` arguments safe to pass to the Semgrep CLI."""
    if not patterns:
        return []
    args: List[str] = []
    for pattern in validate_exclude_paths(patterns):
        args.extend(["--exclude", pattern])
    return args


def trivy_skip_args(patterns: Sequence[str]) -> List[str]:
    """Build ``--skip-dirs`` / ``--skip-files`` arguments for Trivy's ``fs`` scan."""
    if not patterns:
        return []
    args: List[str] = []
    for pattern in validate_exclude_paths(patterns):
        if pattern.endswith("/**"):
            directory = pattern[:-3].rstrip("/")
            args.extend(["--skip-dirs", directory or "."])
        elif pattern.endswith("/"):
            directory = pattern.rstrip("/")
            args.extend(["--skip-dirs", directory or "."])
        else:
            args.extend(["--skip-files", pattern])
    return args
