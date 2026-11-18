"""
EPSS and CISA KEV enrichment (plan 9.11): how likely a CVE is to be exploited, and whether CISA lists it as exploited now.

Two public bulk files, downloaded only when the user presses the button (never during a scan, never in the background):
the EPSS scores (epss.empiricalsecurity.com, published for FIRST's EPSS SIG) and the CISA KEV catalog (www.cisa.gov).
Bulk files on purpose: asking an API per CVE would send the user's vulnerable components off the machine; a file sends nothing.
Both are checked before they replace the cache and kept in a small SQLite file. A finding gets the data when it is read,
never when it is stored, so old scans show current numbers. No data (never downloaded, offline, a bad file) means the keys
are missing: never 0, never an error.
"""
import gzip
import io
import json
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.request
from contextlib import closing
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit

from backend import tls

DB = Path.home() / ".security-agent" / "enrich.db"
EPSS_URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_DOWNLOAD = 20 * 1024 * 1024     # compressed; the real EPSS file is about 3 MB
MAX_UNPACKED = 64 * 1024 * 1024
MIN_EPSS_ROWS = 100_000             # a truncated or wrong file is far below this
MIN_KEV_ROWS = 1_000
CHUNK = 500                         # stay well under SQLite's parameter limit
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_DATE = re.compile(r"\d{4}-\d\d-\d\d")
_refreshing = threading.Lock()

_SCHEMA = """
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, score REAL NOT NULL, pct REAL NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class _SameHost(urllib.request.HTTPRedirectHandler):
    """EPSS answers with a redirect to a dated file: follow it only over https and only on the same host."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        absolute = urljoin(req.full_url, newurl)
        old, new = urlsplit(req.full_url), urlsplit(absolute)
        if new.scheme != "https" or new.hostname != old.hostname:
            raise urllib.error.URLError("redirect to another host refused")
        return super().redirect_request(req, fp, code, msg, headers, absolute)


def fetch(url: str) -> bytes:
    if url not in (EPSS_URL, KEV_URL):
        raise ValueError("refused")
    req = urllib.request.Request(url, headers={"User-Agent": "security-agent"})
    opener = urllib.request.build_opener(_SameHost, urllib.request.HTTPSHandler(context=tls.context()))
    with opener.open(req, timeout=30) as r:      # noqa: S310 (fixed urls above)
        data = r.read(MAX_DOWNLOAD + 1)
    if len(data) > MAX_DOWNLOAD:
        raise ValueError("too large")
    return data


def parse_epss(raw: bytes, min_rows: int = MIN_EPSS_ROWS) -> Tuple[str, List[tuple]]:
    """(score date, [(cve, score, percentile)]) or ValueError. A bad row is skipped; too few good rows is a bad file."""
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
            text = g.read(MAX_UNPACKED + 1)
    except (OSError, EOFError):
        raise ValueError("not a gzip file")
    if len(text) > MAX_UNPACKED:
        raise ValueError("too large")
    lines = text.decode("utf-8", "replace").splitlines()
    found = _DATE.search(lines[0]) if lines and lines[0].startswith("#") else None
    body = lines[1:] if found else lines
    if not found or not body or body[0].strip().lower() != "cve,epss,percentile":
        raise ValueError("unexpected header")
    rows = []
    for line in body[1:]:
        p = line.split(",")
        if len(p) == 3 and _CVE.fullmatch(p[0]):
            try:
                s, c = float(p[1]), float(p[2])
            except ValueError:
                continue
            if 0 <= s <= 1 and 0 <= c <= 1:
                rows.append((p[0], s, c))
    if len(rows) < min_rows:
        raise ValueError("too few rows")
    return found.group(), rows


def parse_kev(raw: bytes, min_rows: int = MIN_KEV_ROWS) -> Tuple[str, List[tuple]]:
    """(catalog version, [(cve, date added)]) or ValueError. Only the id and the date are kept: the free text is not needed."""
    try:
        doc = json.loads(raw.decode("utf-8", "replace"))
        items = doc["vulnerabilities"]
        version = str(doc.get("catalogVersion") or "")[:40]
    except Exception:
        raise ValueError("not a KEV catalog")
    rows = []
    for v in items:
        if isinstance(v, dict) and isinstance(v.get("cveID"), str) and _CVE.fullmatch(v["cveID"]):
            added = str(v.get("dateAdded", ""))[:10]
            rows.append((v["cveID"], added if _DATE.fullmatch(added) else ""))
    if len(rows) < min_rows:
        raise ValueError("too few entries")
    return version, rows


def _conn(db: Path) -> sqlite3.Connection:
    db.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(db, timeout=10)
    c.executescript(_SCHEMA)
    return c


def _meta(c: sqlite3.Connection) -> Dict[str, dict]:
    return {k: json.loads(v) for k, v in c.execute("SELECT key, value FROM meta")}


def status(db: Optional[Path] = None) -> dict:
    """What is cached: {"epss": {...}|None, "kev": {...}|None}. Never raises."""
    try:
        db = db or DB
        if not db.exists():
            return {"epss": None, "kev": None}
        with closing(_conn(db)) as c:
            m = _meta(c)
        return {"epss": m.get("epss"), "kev": m.get("kev")}
    except Exception:
        return {"epss": None, "kev": None}


def _why(e: Exception) -> str:
    """The cause in a few words (found in the VM test: a failed download said nothing about why). The urls are fixed
    public ones, so the reason holds no secret."""
    reason = getattr(e, "reason", None) or (str(e) if str(e) != "" else "")
    return f"{type(e).__name__}: {str(reason)[:80]}".rstrip(": ")


def refresh(fetch_fn: Optional[Callable[[str], bytes]] = None, db: Optional[Path] = None,
            min_epss: int = MIN_EPSS_ROWS, min_kev: int = MIN_KEV_ROWS) -> dict:
    """Download both files, check each, and replace that feed's cache in one transaction. A feed that fails keeps its old
    cache and reports a plain reason; the other feed is unaffected. Raises RuntimeError if a refresh is already running."""
    if not _refreshing.acquire(blocking=False):
        raise RuntimeError("busy")
    try:
        db, fetch_fn = db or DB, fetch_fn or fetch
        errors: Dict[str, str] = {}
        for name, url, parse, floor in (("epss", EPSS_URL, parse_epss, min_epss), ("kev", KEV_URL, parse_kev, min_kev)):
            try:
                raw = fetch_fn(url)
            except Exception as e:
                errors[name] = f"Could not download it ({_why(e)}). Check the connection and try again."
                continue
            try:
                stamp, rows = parse(raw, floor)
            except ValueError:
                errors[name] = "The download was not in the expected format, so the saved copy was kept."
                continue
            meta = {"fetched": int(time.time()), "date" if name == "epss" else "version": stamp, "rows": len(rows)}
            try:
                with closing(_conn(db)) as c, c:
                    c.execute(f"DELETE FROM {name}")
                    c.executemany(f"INSERT OR REPLACE INTO {name} VALUES ({','.join('?' * len(rows[0]))})", rows)
                    c.execute("INSERT OR REPLACE INTO meta VALUES (?, ?)", (name, json.dumps(meta)))
            except sqlite3.Error:
                errors[name] = "The saved copy could not be updated."
        return {**status(db), "errors": errors}
    finally:
        _refreshing.release()


def _cves(f: dict) -> List[str]:
    return [c.upper() for c in (f.get("cve_ids") or []) if isinstance(c, str) and _CVE.fullmatch(c.upper())]


def _stamps(db: Path) -> dict:
    s = status(db)
    return {"epss_date": (s["epss"] or {}).get("date"), "kev_version": (s["kev"] or {}).get("version")}


def apply(findings: List[dict], db: Optional[Path] = None) -> dict:
    """Add epss, epss_percentile, known_exploited and kev_added to findings that name CVEs, in place. A finding with
    several CVEs gets the highest score; one listed CVE is enough for known_exploited. Returns {"epss_date", "kev_version"}
    (None when that feed was never downloaded). Never raises: a missing or damaged cache changes nothing."""
    try:
        db = db or DB
        wanted = sorted({c for f in findings for c in _cves(f)})
        if not wanted or not db.exists():
            return _stamps(db)
        epss: Dict[str, tuple] = {}
        kev: Dict[str, str] = {}
        with closing(_conn(db)) as c:
            for i in range(0, len(wanted), CHUNK):
                part = wanted[i:i + CHUNK]
                marks = ",".join("?" * len(part))
                epss.update({r[0]: (r[1], r[2]) for r in c.execute(f"SELECT cve, score, pct FROM epss WHERE cve IN ({marks})", part)})
                kev.update(dict(c.execute(f"SELECT cve, added FROM kev WHERE cve IN ({marks})", part)))
            m = _meta(c)
        for f in findings:
            ids = _cves(f)
            hit = [epss[i] for i in ids if i in epss]
            if hit:
                f["epss"], f["epss_percentile"] = max(hit)
            listed = sorted(kev[i] for i in ids if i in kev)
            if listed:
                f["known_exploited"], f["kev_added"] = True, listed[0] or None
        return {"epss_date": (m.get("epss") or {}).get("date"), "kev_version": (m.get("kev") or {}).get("version")}
    except Exception:
        return {"epss_date": None, "kev_version": None}
