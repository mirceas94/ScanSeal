"""Import a SARIF 2.1.0 file as a History scan, so results from other tools (CodeQL and others) can be read, compared and
exported here. The file is untrusted: size and result caps, strict structure checks, and nothing in it is opened, fetched or
run. Paths and URIs stay plain text; only http(s) links are kept as references."""

import json
import math
import re
from typing import List, Tuple

from scanners.data_types import Finding, Severity

MAX_BYTES = 5 * 1024 * 1024
MAX_RESULTS = 5000
MAX_RUNS = 20
_CWE = re.compile(r"cwe[-_/ ]?(\d{1,5})", re.I)
_LEVEL = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW, "none": Severity.INFO}


class SarifError(ValueError):
    """The message is shown to the user as it is."""


def _text(v, n: int = 500) -> str:
    return v.strip()[:n] if isinstance(v, str) else ""


def _msg(o, n: int = 1000) -> str:
    return _text(o.get("text"), n) if isinstance(o, dict) else ""


def _dict(v) -> dict:
    return v if isinstance(v, dict) else {}


def _severity(result: dict, rule: dict) -> Severity:
    """GitHub's `security-severity` (a CVSS-like 0-10 score) when the tool gives one, else the SARIF level (default: warning)."""
    for props in (_dict(result.get("properties")), _dict(rule.get("properties"))):
        try:
            score = float(props.get("security-severity"))
        except (TypeError, ValueError):
            continue
        if math.isfinite(score):
            return Severity.CRITICAL if score >= 9 else Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW if score > 0 else Severity.INFO
    level = _text(result.get("level")) or _text(_dict(rule.get("defaultConfiguration")).get("level")) or "warning"
    return _LEVEL.get(level, Severity.MEDIUM)


def _cwes(*sources) -> List[str]:
    out = []
    for props in sources:
        for tag in _dict(props).get("tags") or []:
            m = _CWE.search(tag) if isinstance(tag, str) else None
            if m and int(m.group(1)) > 0 and f"CWE-{int(m.group(1))}" not in out:
                out.append(f"CWE-{int(m.group(1))}")
    return out


def parse_sarif(raw: bytes) -> Tuple[List[Finding], List[dict]]:
    """(findings, one tool-status row per producing tool). Raises SarifError with a plain message."""
    if len(raw) > MAX_BYTES:
        raise SarifError(f"That file is larger than {MAX_BYTES // (1024 * 1024)} MB, the most that can be imported.")
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise SarifError("That file is not valid JSON, so it is not a SARIF file.")
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise SarifError("That file has no SARIF runs. Only SARIF 2.1.0 files can be imported.")
    if doc.get("version") != "2.1.0":
        raise SarifError(f"Only SARIF 2.1.0 can be imported; this file says version {_text(doc.get('version'), 20) or 'unknown'}.")
    if len(doc["runs"]) > MAX_RUNS:
        raise SarifError(f"That file has more than {MAX_RUNS} runs.")
    findings: List[Finding] = []
    counts: dict = {}
    for run in doc["runs"]:
        driver = _dict(_dict(_dict(run).get("tool")).get("driver"))
        tool = (_text(driver.get("name"), 80) or "unknown tool") + " (imported)"
        rules = [r for r in driver.get("rules") or [] if isinstance(r, dict)]
        by_id = {_text(r.get("id"), 200): r for r in rules}
        for res in _dict(run).get("results") or []:
            res = _dict(res)
            if len(findings) >= MAX_RESULTS:
                raise SarifError(f"That file has more than {MAX_RESULTS} results; split it and import the parts.")
            rid = _text(res.get("ruleId"), 200) or _text(_dict(res.get("rule")).get("id"), 200)
            idx = res.get("ruleIndex")
            rule = by_id.get(rid) or (rules[idx] if isinstance(idx, int) and 0 <= idx < len(rules) else {})
            rid = rid or _text(rule.get("id"), 200)
            message = _msg(res.get("message"))
            title = _msg(rule.get("shortDescription"), 200) or _text(rule.get("name"), 200) or rid or message[:120] or "Imported finding"
            phys = _dict(_dict(next(iter(res.get("locations") or []), {})).get("physicalLocation"))
            uri = _text(_dict(phys.get("artifactLocation")).get("uri"), 300)
            line = _dict(phys.get("region")).get("startLine")
            line = line if isinstance(line, int) and not isinstance(line, bool) and 0 < line < 10_000_000 else None
            link = _text(rule.get("helpUri"), 300)
            findings.append(Finding(
                id="", severity=_severity(res, rule), title=title, type=title, description=message or title,
                remediation=_msg(rule.get("help")) or None, location=f"{uri}:{line}" if uri and line else uri,
                file_path=uri or None, line_number=line, scanner_name=tool, rule_id=rid or None, tool_source=[tool],
                references=[link] if link.lower().startswith(("http://", "https://")) else [],
                cve_ids=[], cwe_ids=_cwes(rule.get("properties"), res.get("properties"))))
            counts[tool] = counts.get(tool, 0) + 1
    tools = [{"tool": t, "status": "ok", "findings": n, "detail": "imported from a SARIF file"} for t, n in counts.items()]
    return findings, tools
