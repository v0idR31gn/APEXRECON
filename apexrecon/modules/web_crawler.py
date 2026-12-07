"""Web crawler for classifying linked scripts, stylesheets, pages, and external links."""

import re
from typing import Any, Dict, Optional, Set
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def crawl_website(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Fetch target landing page and extract categorized assets and links."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    url = target.https_url
    resp = safe_request(session, "GET", url, config=cfg)
    if resp is None and not target.scheme_explicit:
        url = f"http://{target.netloc}"
        resp = safe_request(session, "GET", url, config=cfg)

    if resp is None:
        err = {"url": url, "error": "Failed to fetch page for crawling."}
        if not cfg.quiet:
            print(f"{pal.red}[-] {err['error']}{pal.reset}")
        if report:
            report.add_section("web_crawl", err)
        return err

    soup = BeautifulSoup(resp.content, "html.parser")
    base_netloc = urlparse(resp.url).netloc

    js_files: Set[str] = set()
    css_files: Set[str] = set()
    internal_links: Set[str] = set()
    external_links: Set[str] = set()
    forms_count = len(soup.find_all("form"))

    for tag in soup.find_all("script", src=True):
        js_files.add(urljoin(resp.url, tag["src"]))

    for tag in soup.find_all("link", rel=True, href=True):
        rels = [r.lower() for r in tag.get("rel", [])]
        if "stylesheet" in rels:
            css_files.add(urljoin(resp.url, tag["href"]))

    for tag in soup.find_all("a", href=True):
        href = tag["href"].strip()
        if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        full_url = urljoin(resp.url, href)
        parsed = urlparse(full_url)
        if parsed.netloc == base_netloc:
            internal_links.add(full_url)
        elif parsed.scheme in {"http", "https"}:
            external_links.add(full_url)

    data = {
        "url": resp.url,
        "status_code": resp.status_code,
        "forms_count": forms_count,
        "js_files": sorted(js_files),
        "css_files": sorted(css_files),
        "internal_links": sorted(internal_links),
        "external_links": sorted(external_links),
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Web Crawler: {pal.reset}{resp.url}")
        print(f"{pal.green}[+] {pal.cyan}JS Files:       {pal.reset}{len(js_files)}")
        print(f"{pal.green}[+] {pal.cyan}CSS Files:      {pal.reset}{len(css_files)}")
        print(f"{pal.green}[+] {pal.cyan}Internal Links: {pal.reset}{len(internal_links)}")
        print(f"{pal.green}[+] {pal.cyan}External Links: {pal.reset}{len(external_links)}")
        print(f"{pal.green}[+] {pal.cyan}HTML Forms:     {pal.reset}{forms_count}")
        for link in sorted(internal_links)[:20]:
            print(f"    [internal] {link}")
        for link in sorted(external_links)[:10]:
            print(f"    [external] {link}")

    if report:
        report.add_section("web_crawl", data)

    return data
