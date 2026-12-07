"""Asynchronous directory and file brute-force scanner."""

import asyncio
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import aiohttp
from tqdm import tqdm

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

INTERESTING_STATUSES = {200, 204, 301, 302, 303, 307, 308, 401, 403}


def build_candidate_urls(
    base_url: str,
    words: List[str],
    extensions: Optional[List[str]] = None,
) -> List[str]:
    """Generate target URLs from base URL, wordlist entries, and optional extensions."""
    normalized_base = base_url.rstrip("/") + "/"
    exts = [e.strip().lstrip(".") for e in (extensions or []) if e.strip()]
    urls: List[str] = []
    for word in words:
        clean = word.strip().lstrip("/")
        if not clean or clean.startswith("#"):
            continue
        urls.append(urljoin(normalized_base, clean))
        for ext in exts:
            urls.append(urljoin(normalized_base, f"{clean}.{ext}"))
    return urls


async def _scan_urls_async(
    urls: List[str],
    config: ScanConfig,
    allow_redirects: bool = False,
) -> List[Dict[str, Any]]:
    semaphore = asyncio.Semaphore(max(1, config.threads))
    connector = aiohttp.TCPConnector(limit=max(1, config.threads), ssl=config.verify_ssl)
    timeout = aiohttp.ClientTimeout(total=config.timeout)
    headers = {"User-Agent": config.user_agent}
    found: List[Dict[str, Any]] = []

    async def _probe(session: aiohttp.ClientSession, url: str, pbar: tqdm) -> None:
        async with semaphore:
            try:
                async with session.get(
                    url,
                    headers=headers,
                    allow_redirects=allow_redirects,
                    proxy=config.proxy,
                ) as resp:
                    if resp.status in INTERESTING_STATUSES:
                        found.append(
                            {
                                "url": url,
                                "status": resp.status,
                                "content_length": resp.headers.get("Content-Length"),
                            }
                        )
            except Exception:
                pass
            finally:
                pbar.update(1)

    async with aiohttp.ClientSession(connector=connector, timeout=timeout) as session:
        with tqdm(
            total=len(urls),
            desc="Dir Scan",
            unit="req",
            disable=config.quiet,
            leave=False,
        ) as pbar:
            await asyncio.gather(*[_probe(session, u, pbar) for u in urls])

    return found


def scan_directories(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
    extensions: Optional[List[str]] = None,
    allow_redirects: bool = False,
) -> Dict[str, Any]:
    """Brute-force directories/files on `target` using configured wordlist & threads."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    wordlist_path = Path(cfg.default_dir_wordlist)

    if not wordlist_path.exists():
        err = {"error": f"Wordlist not found: {wordlist_path}"}
        if report:
            report.add_section("dir_scan", err)
        return err

    words = wordlist_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    base_url = target.https_url
    urls = build_candidate_urls(base_url, words, extensions=extensions)

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Directory Enumeration: {pal.reset}{base_url}")
        print(f"{pal.cyan}[*] Wordlist: {wordlist_path} ({len(urls)} requests, {cfg.threads} threads){pal.reset}")

    loop = asyncio.new_event_loop()
    try:
        found = loop.run_until_complete(
            _scan_urls_async(urls, cfg, allow_redirects=allow_redirects)
        )
    finally:
        loop.close()

    found.sort(key=lambda item: (item["status"], item["url"]))
    data = {
        "url": base_url,
        "wordlist": str(wordlist_path),
        "total_requests": len(urls),
        "found": found,
    }

    if not cfg.quiet:
        if found:
            for item in found:
                color = pal.green if item["status"] == 200 else pal.yellow
                print(f"{color}[{item['status']}] {item['url']}{pal.reset}")
        else:
            print(f"{pal.yellow}[-] No matching directories or files found.{pal.reset}")

    if report:
        report.add_section("dir_scan", data)
        for item in found:
            if item["status"] == 200:
                report.add_finding(
                    "dir_scan",
                    f"Discovered accessible path ({item['status']})",
                    severity="info",
                    detail=f"HTTP {item['status']} returned for {item['url']}",
                    evidence=item["url"],
                )

    return data
