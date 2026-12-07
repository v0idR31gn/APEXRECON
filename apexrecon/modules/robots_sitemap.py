"""robots.txt and sitemap.xml parser."""

import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def check_robots_and_sitemap(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Fetch and inspect robots.txt and any referenced sitemap.xml."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    base = target.https_url
    robots_url = urljoin(base.rstrip("/") + "/", "robots.txt")
    resp = safe_request(session, "GET", robots_url, config=cfg)
    if resp is None and not target.scheme_explicit:
        base = f"http://{target.netloc}"
        robots_url = urljoin(base.rstrip("/") + "/", "robots.txt")
        resp = safe_request(session, "GET", robots_url, config=cfg)

    sitemaps: List[str] = []
    disallowed: List[str] = []
    robots_content = ""
    robots_found = bool(resp and resp.status_code == 200)

    if robots_found and resp is not None:
        robots_content = resp.text
        for line in robots_content.splitlines():
            stripped = line.strip()
            low = stripped.lower()
            if low.startswith("sitemap:"):
                sitemaps.append(stripped.split(":", 1)[1].strip())
            elif low.startswith("disallow:"):
                path = stripped.split(":", 1)[1].strip()
                if path:
                    disallowed.append(path)

    sitemap_urls: List[str] = []
    for sm in sitemaps[:5]:
        sm_url = urljoin(base.rstrip("/") + "/", sm)
        sm_resp = safe_request(session, "GET", sm_url, config=cfg)
        if sm_resp and sm_resp.status_code == 200:
            sitemap_urls.extend(re.findall(r"<loc>\s*(.*?)\s*</loc>", sm_resp.text))

    data = {
        "robots_url": robots_url,
        "robots_found": robots_found,
        "disallowed_paths": disallowed,
        "sitemaps": sitemaps,
        "sitemap_sample_urls": sitemap_urls[:50],
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Robots & Sitemap Analysis: {pal.reset}{base}")
        if robots_found:
            print(f"{pal.green}[+] {pal.cyan}robots.txt found ({len(disallowed)} Disallow rules){pal.reset}")
            for d in disallowed[:15]:
                print(f"    Disallow: {d}")
            for sm in sitemaps:
                print(f"{pal.green}[+] {pal.cyan}Sitemap: {pal.reset}{sm}")
            if sitemap_urls:
                print(f"{pal.green}[+] {pal.cyan}Extracted URLs from sitemap: {pal.reset}{len(sitemap_urls)}")
        else:
            print(f"{pal.yellow}[-] No robots.txt found.{pal.reset}")

    if report:
        report.add_section("robots_sitemap", data)
        sensitive_disallow = [
            p
            for p in disallowed
            if any(k in p.lower() for k in ("admin", "backup", "config", "secret", "private", "db"))
        ]
        if sensitive_disallow:
            report.add_finding(
                "robots_sitemap",
                "Sensitive-looking paths listed in robots.txt",
                severity="info",
                detail=", ".join(sensitive_disallow[:10]),
                evidence=robots_url,
            )

    return data
