"""Pages Katana found, handed to the tools that run after it (Dalfox, SQLMap, Nuclei).
The list lives on the scan's ScanConfig (`config.crawled`), already filtered to the target host and capped by Katana's adapter."""

import os
from urllib.parse import urlsplit


def crawled(config) -> list:
    return list(getattr(config, "crawled", None) or [])


def url_file(config, target: str, workdir: str, name: str, params_only: bool = False):
    """Path of a file with the target and the crawled URLs, one per line, or None when there is nothing to add.
    params_only: keep only URLs with a query string (Dalfox and SQLMap need parameters to test)."""
    urls = [u for u in crawled(config) if not params_only or urlsplit(u).query]
    if not urls:
        return None
    path = os.path.join(workdir, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(dict.fromkeys([target, *urls])) + "\n")
    return path
