"""Passive historical & OSINT intelligence (Wayback Machine & urlscan.io)."""

from datetime import date
from typing import Any, Dict, List, Optional

from ..core.colors import Palette
from ..core.config import ScanConfig, get_api_keys
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def fetch_wayback(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Query Wayback Machine CDX API for archived URLs over the last 5 years."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    curr_year = date.today().year
    params = {
        "url": f"{target.host}/*",
        "fl": "original",
        "collapse": "urlkey",
        "fastLatest": "true",
        "from": str(curr_year - 5),
        "to": str(curr_year),
        "limit": "500",
    }

    resp = safe_request(
        session,
        "GET",
        "https://web.archive.org/cdx/search/cdx",
        config=cfg,
        params=params,
    )
    urls: List[str] = []
    if resp and resp.status_code == 200:
        urls = sorted({line.strip() for line in resp.text.splitlines() if line.strip()})

    data = {"domain": target.host, "count": len(urls), "urls": urls}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Wayback Machine Archives: {pal.reset}{target.host}")
        print(f"{pal.green}[+] {pal.cyan}Archived URLs Found: {pal.reset}{len(urls)}")
        for u in urls[:30]:
            print(f"    {u}")
        if len(urls) > 30:
            print(f"    ... ({len(urls) - 30} more)")

    if report:
        report.add_section("wayback", data)

    return data


def query_urlscan(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Query urlscan.io search API for historical scans and related domains/IPs."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)
    api_keys = cfg.api_keys or get_api_keys()

    headers = {}
    if api_keys.get("urlscan"):
        headers["API-Key"] = api_keys["urlscan"]

    resp = safe_request(
        session,
        "GET",
        "https://urlscan.io/api/v1/search/",
        config=cfg,
        params={"q": f"domain:{target.host}", "size": 25},
        headers=headers,
    )

    scans: List[Dict[str, Any]] = []
    if resp and resp.status_code == 200:
        try:
            for item in resp.json().get("results", []):
                page = item.get("page") or {}
                task = item.get("task") or {}
                scans.append(
                    {
                        "time": task.get("time"),
                        "url": page.get("url"),
                        "ip": page.get("ip"),
                        "asn": page.get("asn"),
                        "server": page.get("server"),
                        "report": item.get("result"),
                    }
                )
        except Exception:
            pass

    data = {"domain": target.host, "total_results": len(scans), "scans": scans}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] urlscan.io Passive Intel: {pal.reset}{target.host}")
        print(f"{pal.green}[+] {pal.cyan}Recent Scans: {pal.reset}{len(scans)}")
        for scan in scans[:10]:
            print(f"    {scan.get('time')} | {scan.get('ip')} | {scan.get('url')}")

    if report:
        report.add_section("urlscan", data)

    return data
