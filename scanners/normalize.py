"""
Finding normalization and de-duplication
========================================

FindingNormalizer.add() is called by the orchestrator for every finding as it
arrives. All phases share one normalizer, because duplicates cross phases
(header checker vs ZAP, regex/Gitleaks secrets vs Trivy, pip-audit vs Trivy).

For each finding it:
- fills CWE (from the tool, else a keyword table) and derives the OWASP Top 10 2021
  category from the CWE (scanner-supplied categories are ignored: many are invalid);
- builds a dedup key per finding class (dependency, port, header, secret, code, web);
- gives a stable ID = short hash of that key only (no absolute paths, timestamps or
  evidence), so the same issue keeps its ID across runs and folder moves;
- merges duplicates: union of tools/refs/CVEs/CWEs, best severity, specific remediation.
"""

import hashlib
import os
import re
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from scanners.data_types import Finding, Severity

OWASP_2021 = {
    "A01": "Broken Access Control", "A02": "Cryptographic Failures", "A03": "Injection",
    "A04": "Insecure Design", "A05": "Security Misconfiguration",
    "A06": "Vulnerable and Outdated Components", "A07": "Identification and Authentication Failures",
    "A08": "Software and Data Integrity Failures", "A09": "Security Logging and Monitoring Failures",
    "A10": "Server-Side Request Forgery",
}
# Mapped CWE lists from owasp.org/Top10 (2021). CWE-259 is listed under both A02 and A07;
# kept in A07 with CWE-798 so all hard-coded credentials land in one category.
_OWASP_CWES = {
    "A01": [22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441,
            497, 538, 540, 548, 552, 566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275],
    "A02": [261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336,
            337, 338, 340, 347, 523, 720, 757, 759, 760, 780, 818, 916],
    "A03": [20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100,
            113, 116, 138, 184, 470, 471, 564, 610, 643, 644, 652, 917],
    "A04": [73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444,
            451, 472, 501, 522, 525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807,
            840, 841, 927, 1021, 1173],
    "A05": [2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004,
            1032, 1174],
    "A06": [937, 1035, 1104],
    "A07": [255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613,
            620, 640, 798, 940, 1216],
    "A08": [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
    "A09": [117, 223, 532, 778],
    "A10": [918],
}
CWE_TO_OWASP = {cwe: code for code, cwes in _OWASP_CWES.items() for cwe in cwes}
_KIND_OWASP = {"dep": "A06", "port": "A05", "header": "A05"}  # when the CWE is not in any list

# Security headers: canonical name, CWE and severity (the values ZAP uses for the same
# alerts, so the result does not depend on which tool ran), regex
_HEADERS = [
    ("content-security-policy", 693, Severity.MEDIUM, r"content[- ]security[- ]policy|\bcsp\b"),
    ("x-frame-options", 1021, Severity.MEDIUM, r"x-frame-options|clickjacking|\bxfo\b"),
    ("x-content-type-options", 693, Severity.LOW, r"x-content-type-options|\bcto\b"),
    ("strict-transport-security", 319, Severity.LOW, r"strict[- ]transport[- ]security|\bhsts\b"),
    ("x-xss-protection", 693, Severity.INFO, r"x-xss-protection|\bxsp\b"),  # deprecated header
]

# Fallback when a tool gives no CWE; first match wins (title + rule id)
_KEYWORD_CWE = [
    (r"secret|api[ _-]?key|access key|private key|password|credential|token", 798),
    (r"command injection|os\.system|shell[ =_]|subprocess", 78),
    (r"sql injection|\bsqli\b|database access", 89),
    (r"\bxss\b|cross[- ]site scripting", 79),
    (r"path traversal|directory traversal", 22),
    (r"deserializ|pickl|yaml\.load", 502),
    (r"code injection|\beval\b|\bexec\b", 94),
    (r"server[- ]side request forgery|\bssrf\b", 918),
    (r"open redirect", 601),
    (r"\bcsrf\b|cross[- ]site request forgery", 352),
    (r"directory (listing|browsing)", 548),
    (r"sensitive (directory|path|file)", 538),
    (r"httponly", 1004),
    (r"cookie.*secure|secure flag", 614),
    (r"weak (hash|crypto|cipher)|\bmd5\b|\bsha1\b", 327),
    (r"version (disclosure|information)|x-powered-by|server leaks", 200),
]

# CWEs that describe the whole site, not one page: dedupe per origin
_SITE_WIDE = {16, 200, 319, 497, 525, 614, 693, 1004, 1021, 1275}

# ZAP alerts raised once per URL that say the same thing about the whole site: one finding per origin
_SITE_WIDE_TITLES = {"modern web application", "cross-domain misconfiguration", "user agent fuzzer"}

_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}
_GENERIC_FIX = re.compile(r"^(Fix the issue identified at|Review and fix the|Update \S+ to a patched version)")
_PLACEHOLDER_SEV_TOOLS = {"pip-audit"}  # reports no severity; its Medium is a placeholder


def _cwe_num(c) -> Optional[int]:
    m = re.search(r"\d+", str(c))
    n = int(m.group()) if m else 0
    return n if n > 0 else None


def owasp_label(code: str) -> str:
    return f"{code}:2021 - {OWASP_2021[code]}"


def _norm_pkg(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()  # PEP 503


def _split_file_loc(loc: str) -> Tuple[str, Optional[int]]:
    """'C:\\a\\b.py:15' -> ('C:\\a\\b.py', 15)."""
    path, sep, line = loc.rpartition(":")
    if sep and line.isdigit() and path:
        return path, int(line)
    return loc, None


def _origin_path(url: str) -> Tuple[str, str]:
    p = urlparse(url.strip())
    port = p.port or (443 if p.scheme == "https" else 80)
    return f"{p.scheme}://{(p.hostname or '').lower()}:{port}", (p.path.rstrip("/") or "/")


def _fp_rel_path(path: str) -> str:
    """Normalize a relative file path the same way _rel() does for stored locations."""
    path = (path or "").replace("\\", "/")
    path = path[2:] if path.startswith("./") else path
    return path.lower() if os.name == "nt" else path


def _evidence_snippet(evidence: Optional[str], title: str = "") -> str:
    for raw in (evidence or "").splitlines():
        if raw.strip():
            return re.sub(r"\s+", " ", raw).strip()[:200]
    return re.sub(r"\s+", " ", (title or "")).strip().lower()[:200]


def compute_fingerprint(f: Finding, kind: str, rel_path: str) -> Optional[str]:
    """Location-independent fingerprint for code/secret findings: excludes the line number,
    so a finding keeps its fingerprint when the code moves down the file. None for other kinds."""
    if kind not in ("code", "secret") or not rel_path:
        return None
    rule_id_or_cwe = (f.rule_id or (f.cwe_ids[0] if f.cwe_ids else "") or "").strip().lower()
    snippet = _evidence_snippet(f.evidence, f.title)
    digest = hashlib.sha1(repr((kind, rel_path, rule_id_or_cwe, snippet)).encode(),
                          usedforsecurity=False).hexdigest()[:12].upper()
    return "FP-" + digest


def finding_fingerprint(finding_dict: dict) -> Optional[str]:
    """Fingerprint of a stored finding dict: its stored fingerprint, else computed from its fields."""
    if not isinstance(finding_dict, dict):
        return None
    stored = finding_dict.get("fingerprint")
    if stored:
        return stored
    loc = (finding_dict.get("location") or "").strip()
    title = finding_dict.get("title") or ""
    if loc.startswith(("http://", "https://")):
        return None
    tool_source = finding_dict.get("tool_source") or []
    if any("MOCK" in str(t).upper() for t in tool_source):
        return None
    rule_id = str(finding_dict.get("rule_id") or "")
    if rule_id.startswith(("trivy.license", "guarddog.")):
        return None
    fid = str(finding_dict.get("id") or "")
    title_l = title.lower()
    if finding_dict.get("cve_ids") or fid.startswith(("TRIVY-CVE", "TRIVY-GHSA", "PIP-", "NPM-")) \
            or title_l.startswith("vulnerable dependency"):
        return None
    if fid.startswith("NMAP-") or title_l.startswith("open port") or " -> " in loc:
        return None
    if loc:
        path, _ = _split_file_loc(loc)
    else:
        path = finding_dict.get("file_path") or ""
    if not path:
        return None
    rel_path = _fp_rel_path(path)
    cwe_ids = finding_dict.get("cwe_ids") or []
    kind = "secret" if cwe_ids and cwe_ids[0] == "CWE-798" else "code"
    rule_id_or_cwe = (rule_id or (cwe_ids[0] if cwe_ids else "") or "").strip().lower()
    snippet = _evidence_snippet(finding_dict.get("evidence"), title)
    digest = hashlib.sha1(repr((kind, rel_path, rule_id_or_cwe, snippet)).encode(),
                          usedforsecurity=False).hexdigest()[:12].upper()
    return "FP-" + digest


class FindingNormalizer:
    def __init__(self, source_root: str = "", strip_root: bool = False,
                 exclude_fn: Optional[Callable[[str], bool]] = None):
        self.source_root = os.path.abspath(source_root) if source_root else ""
        self.strip_root = strip_root       # a temporary clone: shown paths are repo-relative, the folder name never appears
        self.exclude_fn = exclude_fn       # optional path predicate: excluded findings are dropped and counted
        self.excluded_count = 0
        self.by_key: Dict[tuple, Finding] = {}
        self._dep_alias: Dict[tuple, tuple] = {}   # (pkg, any vuln id/alias) -> key

    def add(self, f: Finding, phase: str = "") -> Tuple[Finding, bool]:
        """Normalize f; return (stored finding, True if new / False if merged into an existing one)."""
        if not f.scanner_name or f.scanner_name == "Unknown":
            f.scanner_name = phase or "Unknown"
        if self.strip_root and self.source_root:
            f.file_path, f.location = self._shown(f.file_path), self._shown(f.location)
        if self.exclude_fn is not None:
            candidate = self._exclude_candidate(f)
            if candidate and self.exclude_fn(candidate):
                self.excluded_count += 1
                return f, False
        f.tool_source = list(f.tool_source or [])
        f.cve_ids = sorted(set(f.cve_ids or []))
        f.references = list(dict.fromkeys(f.references or []))
        hdr = self._header(f)
        if hdr and (f.location or "").startswith(("http://", "https://")):
            f.severity = hdr[2]
        self._fill_cwe(f, hdr)
        key, aliases = self._key(f, hdr)
        key = next((self._dep_alias[a] for a in aliases if a in self._dep_alias), key)
        for a in aliases:
            self._dep_alias[a] = key
        # a vulnerable package is A06 whatever the CWE of the bug inside it
        code = "A06" if key[0] == "dep" else next(
            (CWE_TO_OWASP[n] for n in map(_cwe_num, f.cwe_ids) if n in CWE_TO_OWASP), _KIND_OWASP.get(key[0]))
        f.owasp_category = owasp_label(code) if code else ""
        f.fingerprint = compute_fingerprint(f, key[0], key[1])
        if key in self.by_key:
            return self._merge(self.by_key[key], f), False
        f.id = "SA-" + hashlib.sha1(repr(key).encode(), usedforsecurity=False).hexdigest()[:10].upper()
        self.by_key[key] = f
        return f, True

    @property
    def findings(self) -> List[Finding]:
        return list(self.by_key.values())

    # --- classification -------------------------------------------------
    def _header(self, f: Finding) -> Optional[Tuple[str, int]]:
        text = f"{f.title} {f.type or ''}"
        if "header" not in text.lower():
            return None
        return next(((name, cwe, sev) for name, cwe, sev, rx in _HEADERS if re.search(rx, text, re.I)), None)

    def _fill_cwe(self, f: Finding, hdr) -> None:
        cwes = [n for n in map(_cwe_num, f.cwe_ids or []) if n]
        if not cwes and hdr:
            cwes = [hdr[1]]
        if not cwes:
            text = f"{f.title} {f.rule_id or ''}".lower()
            cwes = [c for rx, c in _KEYWORD_CWE if re.search(rx, text)][:1]
        f.cwe_ids = [f"CWE-{n}" for n in dict.fromkeys(cwes)]

    def _shown(self, text):
        """text with the clone folder removed, so an absolute path inside it becomes repo-relative (any slash style)."""
        if not text:
            return text
        for root in {self.source_root, self.source_root.replace("\\", "/")}:
            text = re.sub(re.escape(root) + r"[\\/]*", "", text, flags=re.I if os.name == "nt" else 0)
        return text

    def _rel(self, path: str) -> str:
        if self.source_root and os.path.isabs(path):
            try:
                path = os.path.relpath(path, self.source_root)
            except ValueError:  # different drive
                pass
        path = path.replace("\\", "/")
        path = path[2:] if path.startswith("./") else path
        return path.lower() if os.name == "nt" else path    # Windows paths ignore case; Config.py and config.py differ elsewhere

    def _exclude_candidate(self, f: Finding) -> Optional[str]:
        """Path to test against exclude_fn: file_path, else the file part of a non-URL/non-port location
        (including the manifest path on the left of 'manifest -> pkg@ver')."""
        if f.file_path:
            return f.file_path
        loc = (f.location or "").strip()
        if not loc or loc.startswith(("http://", "https://")):
            return None
        if (f.id or "").startswith("NMAP-") or (f.title or "").lower().startswith("open port"):
            return None
        if " -> " in loc:
            left = loc.split(" -> ", 1)[0].strip()
            return left or None
        path, _ = _split_file_loc(loc)
        return path or None

    def _key(self, f: Finding, hdr) -> Tuple[tuple, List[tuple]]:
        loc = (f.location or "").strip()
        title = re.sub(r"\s+", " ", (f.title or "").lower()).strip()
        cwe = f.cwe_ids[0] if f.cwe_ids else ""
        if any("MOCK" in t.upper() for t in f.tool_source):  # never merge mock data with real findings
            return ("mock", title, loc), []
        if (f.rule_id or "").startswith("trivy.license"):   # compliance notes: never merged with a CVE finding
            return ("license", loc, title), []
        if (f.rule_id or "").startswith("guarddog."):       # a heuristic note per package and rule: never merged with a CVE or another rule
            return ("guarddog", loc, f.rule_id), []
        if f.cve_ids or (f.id or "").startswith(("TRIVY-CVE", "TRIVY-GHSA", "PIP-", "NPM-")) \
                or title.startswith("vulnerable dependency"):
            m = re.search(r"->\s*([^@=\s]+)", loc)
            pkg = _norm_pkg(m.group(1)) if m else title
            raw = re.sub(r"^(TRIVY-|PIP-|NPM-)", "", f.id or "")
            if m:
                raw = re.sub(re.escape("-" + m.group(1)) + "$", "", raw)
            ids = f.cve_ids or [raw or title]
            return ("dep", pkg, ids[0]), [(pkg, i) for i in set(ids) | ({raw} if raw else set())]
        if (f.id or "").startswith("NMAP-") or title.startswith("open port"):
            return ("port", loc.lower()), []
        if loc.startswith(("http://", "https://")):
            url, _, param = loc.partition(" (param: ")
            param = param.rstrip(")").lower()
            origin, path = _origin_path(url)
            if hdr:
                return ("header", origin, hdr[0]), []
            if title in _SITE_WIDE_TITLES:
                return ("web", origin, "", title), []
            if _cwe_num(cwe) in _SITE_WIDE:  # title kept: ZAP has many distinct alerts per CWE
                return ("web", origin, cwe, param, title), []
            return ("web", origin, path, param, cwe or title), []
        path, line = _split_file_loc(loc)
        rel = self._rel(path)
        if cwe == "CWE-798":
            return ("secret", rel, line), []
        return ("code", rel, line, cwe or title), []

    # --- merge ----------------------------------------------------------
    def _merge(self, cur: Finding, new: Finding) -> Finding:
        cur_real = not set(cur.tool_source) <= _PLACEHOLDER_SEV_TOOLS
        new_real = not set(new.tool_source) <= _PLACEHOLDER_SEV_TOOLS
        if (new_real and not cur_real) or (new_real == cur_real and _RANK[new.severity] > _RANK[cur.severity]):
            cur.severity = new.severity
        cur.tool_source = list(dict.fromkeys(cur.tool_source + new.tool_source))
        cur.references = list(dict.fromkeys((cur.references or []) + (new.references or [])))
        cur.cve_ids = sorted(set(cur.cve_ids) | set(new.cve_ids))
        cur.cwe_ids = list(dict.fromkeys(cur.cwe_ids + new.cwe_ids))
        if (not cur.remediation or _GENERIC_FIX.match(cur.remediation)) and new.remediation \
                and not _GENERIC_FIX.match(new.remediation):
            cur.remediation = new.remediation
        if len(new.description or "") > len(cur.description or ""):
            cur.description = new.description
        if new.cvss_score is not None and (cur.cvss_score is None or new.cvss_score > cur.cvss_score):
            cur.cvss_score = new.cvss_score
        if new.scanner_name and new.scanner_name not in cur.scanner_name.split(", "):
            cur.scanner_name += ", " + new.scanner_name
        if not cur.fingerprint and new.fingerprint:
            cur.fingerprint = new.fingerprint
        return cur
