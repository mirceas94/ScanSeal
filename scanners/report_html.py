"""
Self-contained HTML report (no scripts, no external requests).

Everything that comes from a scan (titles, evidence, URLs) is attacker-influenced, so every value goes through
html.escape and links are only made for http(s) URLs.
"""

import datetime
from collections import Counter
from html import escape
from typing import Dict, List, Optional

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
_RANK = {s: i for i, s in enumerate(SEVERITIES)}
_EVIDENCE_MAX = 2000

_CSS = """
:root{--bg:#0f1318;--panel:#171d25;--line:#2a323d;--text:#e6eaf0;--muted:#8a95a5;
--Critical:#ff5c5c;--High:#ff9440;--Medium:#f2c94c;--Low:#5cc98a;--Info:#6fa8ff}
@media (prefers-color-scheme:light){:root{--bg:#f6f7f9;--panel:#fff;--line:#dde1e7;--text:#1b2230;--muted:#5d6878;
--Critical:#c62828;--High:#d9650d;--Medium:#a67c00;--Low:#1f8a4c;--Info:#2563c9}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,Segoe UI,sans-serif}
main{max-width:1000px;margin:0 auto;padding:32px 20px 64px}
h1{margin:0 0 4px;font-size:26px}h2{margin:36px 0 12px;font-size:18px}
.meta{color:var(--muted);font-size:13px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px 18px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-top:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:26px}.card span{color:var(--muted);font-size:12px}
.bar{display:flex;height:12px;border-radius:6px;overflow:hidden;background:var(--line);margin-top:14px}
.bar i{display:block;height:100%}
.row{display:flex;align-items:center;gap:10px;margin:6px 0;font-size:13px}
.row .name{width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.row .track{flex:1;height:8px;background:var(--line);border-radius:4px}
.row .track i{display:block;height:100%;background:var(--Info);border-radius:4px}
.badge{display:inline-block;min-width:64px;text-align:center;padding:1px 8px;border-radius:999px;font-size:12px;
font-weight:600;color:#111}
.Critical{background:var(--Critical)}.High{background:var(--High)}.Medium{background:var(--Medium)}
.Low{background:var(--Low)}.Info{background:var(--Info)}
ol.fix{margin:0;padding-left:20px}ol.fix li{margin:8px 0}
details{background:var(--panel);border:1px solid var(--line);border-radius:10px;margin:8px 0}
summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:center}
summary .t{flex:1;font-weight:600}
.body{padding:0 16px 14px;border-top:1px solid var(--line)}
.body h4{margin:14px 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.body p{margin:0;white-space:pre-wrap;overflow-wrap:anywhere}
pre{margin:0;padding:10px;background:var(--bg);border:1px solid var(--line);border-radius:6px;overflow:auto;
white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px}
a{color:var(--Info)}code{font-size:13px}
.status{width:100%;border-collapse:collapse;font-size:13px}
.status td,.status th{padding:5px 8px;border-bottom:1px solid var(--line);text-align:left}
@media print{body{background:#fff;color:#000}details{break-inside:avoid}}
"""


def _e(v) -> str:
    return escape("" if v is None else str(v))


def _link(url: str) -> str:
    u = str(url).strip()
    if u.lower().startswith(("http://", "https://")):
        return f'<a href="{escape(u, quote=True)}" rel="noopener noreferrer">{escape(u)}</a>'
    return _e(u)


def _sev(f: dict) -> str:
    s = str(f.get("severity") or "Info")
    return s if s in _RANK else "Info"


def _title(f: dict) -> str:
    return f.get("title") or f.get("type") or "Finding"


def _where(f: dict) -> str:
    if f.get("file_path"):
        return f"{f['file_path']}:{f['line_number']}" if f.get("line_number") else str(f["file_path"])
    return str(f.get("endpoint") or f.get("location") or "")


def _section(title: str, body: str) -> str:
    return f"<h4>{_e(title)}</h4>{body}" if body else ""


def _finding_html(f: dict, open_all: bool = False) -> str:
    sev = _sev(f)
    ids = ", ".join(x for x in [*(f.get("cwe_ids") or []), *(f.get("cve_ids") or []), f.get("owasp_category") or ""] if x)
    refs = "".join(f"<div>{_link(r)}</div>" for r in (f.get("references") or []))
    evidence = str(f.get("evidence") or "")
    if len(evidence) > _EVIDENCE_MAX:
        evidence = evidence[:_EVIDENCE_MAX] + "\n... (truncated)"
    meta = " · ".join(x for x in [", ".join(f.get("tool_source") or []) or f.get("scanner_name") or "",
                                  f"CVSS {f['cvss_score']}" if f.get("cvss_score") is not None else ""] if x)
    exploit = " · ".join(x for x in [
        f"Known exploited (CISA KEV{', added ' + str(f['kev_added']) if f.get('kev_added') else ''})" if f.get("known_exploited") else "",
        f"EPSS {f['epss'] * 100:.1f}% chance of exploitation in the next 30 days" if isinstance(f.get("epss"), (int, float)) else ""] if x)
    parts = [
        _section("Where", f"<p><code>{_e(_where(f))}</code></p>" if _where(f) else ""),
        _section("Description", f"<p>{_e(f.get('description'))}</p>" if f.get("description") else ""),
        _section("How to fix", f"<p>{_e(f.get('remediation'))}</p>" if f.get("remediation") else ""),
        _section("Evidence", f"<pre>{_e(evidence)}</pre>" if evidence else ""),
        _section("Classification", f"<p>{_e(ids)}</p>" if ids else ""),
        _section("Exploitation", f"<p>{_e(exploit)}</p>" if exploit else ""),
        _section("Found by", f"<p>{_e(meta)}</p>" if meta else ""),
        _section("References", refs),
    ]
    return (f'<details{" open" if open_all else ""}><summary><span class="badge {sev}">{sev}</span>'
            f'<span class="t">{_e(_title(f))}</span></summary><div class="body">{"".join(parts)}</div></details>')


def _fix_first(findings: List[dict], limit: int = 8) -> str:
    """Findings that share the same fix text are one task; order tasks by worst severity, then by how many."""
    groups: Dict[str, dict] = {}
    for f in findings:
        fix = (f.get("remediation") or "").strip()
        if not fix:
            continue
        g = groups.setdefault(fix, {"worst": "Info", "n": 0, "title": _title(f)})
        g["n"] += 1
        if _RANK[_sev(f)] < _RANK[g["worst"]]:
            g["worst"], g["title"] = _sev(f), _title(f)
    ordered = sorted(groups.items(), key=lambda kv: (_RANK[kv[1]["worst"]], -kv[1]["n"]))[:limit]
    if not ordered:
        return ""
    def item(fix, g):
        more = f" (+{g['n'] - 1} similar)" if g["n"] > 1 else ""
        return (f'<li><span class="badge {g["worst"]}">{g["worst"]}</span> <b>{_e(g["title"])}</b>{more}'
                f'<br>{_e(fix)}</li>')
    items = "".join(item(fix, g) for fix, g in ordered)
    return f'<h2>Fix first</h2><div class="panel"><ol class="fix">{items}</ol></div>'


def _by_tool(findings: List[dict]) -> str:
    c = Counter(t for f in findings for t in (f.get("tool_source") or [f.get("scanner_name") or "unknown"]))
    if not c:
        return ""
    top = max(c.values())
    rows = "".join(f'<div class="row"><span class="name">{_e(n)}</span><span class="track">'
                   f'<i style="width:{round(100 * v / top)}%"></i></span><span>{v}</span></div>'
                   for n, v in c.most_common())
    return f'<h2>Findings by tool</h2><div class="panel">{rows}</div>'


def _tool_status(statuses: Optional[List[dict]]) -> str:
    rows = "".join(f'<tr><td>{_e(s.get("tool"))}</td><td>{_e(s.get("status"))}</td><td>{_e(s.get("findings"))}</td>'
                   f'<td>{_e(s.get("detail"))}</td></tr>' for s in (statuses or []))
    if not rows:
        return ""
    return ('<h2>Tool status</h2><div class="panel"><table class="status"><tr><th>Tool</th><th>Status</th>'
            f'<th>Findings</th><th>Note</th></tr>{rows}</table></div>')


def _exclusion_note(exclude_paths: Optional[List[str]], excluded_count: int) -> str:
    """Disclosure line for path patterns filtered out of a source scan (all patterns escaped)."""
    patterns = [str(p) for p in (exclude_paths or []) if str(p)]
    if not patterns:
        return ""
    count = max(0, int(excluded_count or 0))
    filtered = f", {count} finding(s) filtered" if count > 0 else ""
    pats = ", ".join(f"<code>{_e(p)}</code>" for p in patterns)
    return f'<div class="meta">{len(patterns)} path pattern(s) excluded{filtered}: {pats}</div>'


def render_html(findings: List[dict], target: str = "", tool_status: Optional[List[dict]] = None,
                generated: Optional[datetime.datetime] = None, open_all: bool = False, suppressed: int = 0,
                enrichment: Optional[dict] = None, exclude_paths: Optional[List[str]] = None,
                excluded_count: int = 0) -> str:
    """findings: Finding.to_dict() dicts. tool_status: optional `tool_status` event payloads.
    suppressed: how many findings the user suppressed (false positive / accepted risk); they are not in `findings`.
    enrichment: {"epss_date", "kev_version"} when EPSS / KEV data was added to the findings (backend.enrich.apply).
    exclude_paths/excluded_count: path patterns filtered out of the scan and how many findings they dropped."""
    ts = (generated or datetime.datetime.now()).strftime("%Y-%m-%d %H:%M")
    # inside a severity: known exploited first, then the higher exploitation chance
    ordered = sorted(findings, key=lambda f: (_RANK[_sev(f)], not f.get("known_exploited"), -(f.get("epss") or 0)))
    counts = Counter(_sev(f) for f in ordered)
    total = len(ordered)
    cards = "".join(f'<div class="card"><b style="color:var(--{s})">{counts.get(s, 0)}</b><span>{s}</span></div>'
                    for s in SEVERITIES)
    bar = "".join(f'<i class="{s}" style="width:{100 * counts[s] / total:.2f}%"></i>' for s in SEVERITIES if counts.get(s))
    worst = next((s for s in SEVERITIES if counts.get(s)), None)
    verdict = f"{total} finding(s); the worst is <b>{worst}</b>." if worst else "No findings were reported."
    exploited = sum(1 for f in ordered if f.get("known_exploited"))
    if exploited:
        verdict += f" <b>{exploited}</b> known to be exploited (CISA KEV)."
    if suppressed > 0:
        verdict += f" {int(suppressed)} more suppressed by the user (false positive or accepted risk) and not shown."
    if enrichment and (enrichment.get("epss_date") or enrichment.get("kev_version")) and any(f.get("epss") is not None or f.get("known_exploited") for f in ordered):
        verdict += (f' <span class="meta">Exploitation data: EPSS scores of {_e(enrichment.get("epss_date") or "n/a")} '
                    f'(FIRST EPSS SIG, Empirical Security), CISA KEV catalog {_e(enrichment.get("kev_version") or "n/a")}.</span>')
    bar_html = f'<div class="bar">{bar}</div>' if bar else ""
    body = "".join(_finding_html(f, open_all) for f in ordered) or '<div class="panel">Nothing to show.</div>'
    return (f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f'<title>Security report - {_e(target or "scan")}</title><style>{_CSS}</style></head><body><main>'
            f'<h1>Security report</h1><div class="meta">Target: {_e(target or "n/a")} · {ts}</div>'
            f'{_exclusion_note(exclude_paths, excluded_count)}'
            f'<div class="panel" style="margin-top:16px"><p>{verdict}</p>'
            f'{bar_html}</div><div class="cards">{cards}</div>'
            f'{_fix_first(ordered)}{_by_tool(ordered)}{_tool_status(tool_status)}'
            f'<h2>Findings</h2>{body}</main></body></html>')


def write_html(findings: List[dict], path: str, target: str = "", tool_status: Optional[List[dict]] = None) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(render_html(findings, target, tool_status))
