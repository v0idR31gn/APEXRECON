"""Subdomain discovery, live host probing, and subdomain takeover detection."""

import asyncio
import json
import re
from typing import Any, Dict, List, Optional, Set, Tuple

import aiohttp
import dns.resolver

from ..core.colors import Palette
from ..core.config import ScanConfig, get_api_keys
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

# Common dangling CNAME takeover signatures: (cname_substring, body_fingerprint, service_name)
TAKEOVER_SIGNATURES: Tuple[Tuple[str, str, str], ...] = (
    ("github.io", "There isn't a GitHub Pages site here", "GitHub Pages"),
    ("herokuapp.com", "No such app", "Heroku"),
    ("s3.amazonaws.com", "NoSuchBucket", "AWS S3"),
    ("s3-website", "NoSuchBucket", "AWS S3 Website"),
    ("netlify.app", "Not Found - Request ID", "Netlify"),
    ("vercel.app", "The deployment could not be found", "Vercel"),
    ("azurewebsites.net", "404 Web Site not found", "Azure App Service"),
    ("pantheonsite.io", "404 error unknown site!", "Pantheon"),
    ("fastly.net", "Fastly error: unknown domain", "Fastly"),
)


def _extract_subdomains(text: str, domain: str) -> Set[str]:
    pattern = rf"\b(?:[a-zA-Z0-9-]+\.)+{re.escape(domain)}\b"
    return {match.lower().lstrip("*.") for match in re.findall(pattern, text, re.IGNORECASE)}


def check_cname_takeover(subdomain: str, timeout: float = 4.0) -> Optional[Dict[str, str]]:
    """Resolve CNAME for `subdomain` and check if it matches a known takeover provider."""
    resolver = dns.resolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        answers = resolver.resolve(subdomain, "CNAME")
        for rdata in answers:
            cname = str(rdata.target).rstrip(".").lower()
            for cname_sig, body_sig, service in TAKEOVER_SIGNATURES:
                if cname_sig in cname:
                    return {
                        "subdomain": subdomain,
                        "cname": cname,
                        "service": service,
                        "body_fingerprint": body_sig,
                    }
    except Exception:
        return None
    return None


async def _probe_single_host(
    semaphore: asyncio.Semaphore,
    session: aiohttp.ClientSession,
    host: str,
    timeout: float,
) -> Optional[Dict[str, Any]]:
    async with semaphore:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=timeout),
                    allow_redirects=True,
                ) as resp:
                    text = await resp.text(errors="ignore")
                    title_match = re.search(
                        r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL
                    )
                    title = (
                        re.sub(r"\s+", " ", title_match.group(1)).strip()[:80]
                        if title_match
                        else ""
                    )
                    return {
                        "subdomain": host,
                        "url": str(resp.url),
                        "status": resp.status,
                        "title": title,
                        "body_snippet": text[:2048],
                    }
            except Exception:
                continue
    return None


async def _probe_hosts_async(
    hosts: List[str],
    concurrency: int = 25,
    timeout: float = 5.0,
    verify_ssl: bool = True,
) -> List[Dict[str, Any]]:
    semaphore = asyncio.Semaphore(max(1, concurrency))
    connector = aiohttp.TCPConnector(limit=max(1, concurrency), ssl=verify_ssl)
    async with aiohttp.ClientSession(connector=connector) as session:
        tasks = [_probe_single_host(semaphore, session, h, timeout) for h in hosts]
        results = await asyncio.gather(*tasks, return_exceptions=True)
    return [r for r in results if isinstance(r, dict)]


def probe_live_subdomains(
    subdomains: List[str],
    config: Optional[ScanConfig] = None,
) -> List[Dict[str, Any]]:
    """Probe discovered subdomains for live HTTP/HTTPS responses."""
    if not subdomains:
        return []
    cfg = config or ScanConfig()
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(
            _probe_hosts_async(
                subdomains,
                concurrency=cfg.threads,
                timeout=cfg.timeout,
                verify_ssl=cfg.verify_ssl,
            )
        )
    finally:
        loop.close()


def enumerate_subdomains(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
    probe_live: bool = True,
    check_takeover: bool = True,
) -> Dict[str, Any]:
    """Enumerate subdomains from passive sources, optionally probe live hosts & takeovers."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    domain = target.host
    api_keys = cfg.api_keys or get_api_keys()
    session = build_session(cfg)

    sources: Dict[str, List[str]] = {}
    all_subs: Set[str] = set()

    # 1. crt.sh
    resp = safe_request(session, "GET", f"https://crt.sh/?q=%.{domain}&output=json", config=cfg)
    if resp and resp.status_code == 200:
        crt_found: Set[str] = set()
        try:
            for entry in resp.json():
                for name in str(entry.get("name_value", "")).splitlines():
                    crt_found.update(_extract_subdomains(name, domain))
        except Exception:
            crt_found.update(_extract_subdomains(resp.text, domain))
        sources["crt.sh"] = sorted(crt_found)
        all_subs.update(crt_found)

    # 2. RapidDNS
    resp = safe_request(session, "GET", f"https://rapiddns.io/subdomain/{domain}?full=1", config=cfg)
    if resp and resp.status_code == 200:
        rapid = _extract_subdomains(resp.text, domain)
        sources["rapiddns"] = sorted(rapid)
        all_subs.update(rapid)

    # 3. AnubisDB
    resp = safe_request(session, "GET", f"https://jldc.me/anubis/subdomains/{domain}", config=cfg)
    if resp and resp.status_code == 200:
        try:
            anubis = {s.lower() for s in json.loads(resp.text) if isinstance(s, str)}
            sources["anubis"] = sorted(anubis)
            all_subs.update(anubis)
        except Exception:
            pass

    # 4. HackerTarget hostsearch
    resp = safe_request(session, "GET", f"https://api.hackertarget.com/hostsearch/?q={domain}", config=cfg)
    if resp and resp.status_code == 200 and "error" not in resp.text.lower():
        ht_subs = _extract_subdomains(resp.text, domain)
        sources["hackertarget"] = sorted(ht_subs)
        all_subs.update(ht_subs)

    # 5. VirusTotal (if API key configured)
    if api_keys.get("virustotal"):
        resp = safe_request(
            session,
            "GET",
            f"https://www.virustotal.com/api/v3/domains/{domain}/subdomains?limit=100",
            config=cfg,
            headers={"x-apikey": api_keys["virustotal"]},
        )
        if resp and resp.status_code == 200:
            try:
                vt_subs = {item["id"].lower() for item in resp.json().get("data", [])}
                sources["virustotal"] = sorted(vt_subs)
                all_subs.update(vt_subs)
            except Exception:
                pass

    # 6. SecurityTrails (if API key configured)
    if api_keys.get("securitytrails"):
        resp = safe_request(
            session,
            "GET",
            f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
            config=cfg,
            headers={"APIKEY": api_keys["securitytrails"]},
        )
        if resp and resp.status_code == 200:
            try:
                st_subs = {
                    f"{sub}.{domain}".lower()
                    for sub in resp.json().get("subdomains", [])
                }
                sources["securitytrails"] = sorted(st_subs)
                all_subs.update(st_subs)
            except Exception:
                pass

    sorted_subs = sorted(all_subs)
    live_hosts: List[Dict[str, Any]] = []
    takeover_candidates: List[Dict[str, str]] = []

    if probe_live and sorted_subs:
        live_hosts = probe_live_subdomains(sorted_subs[:200], config=cfg)

    live_by_host = {item["subdomain"]: item for item in live_hosts}

    if check_takeover and sorted_subs:
        for sub in sorted_subs[:100]:
            candidate = check_cname_takeover(sub, timeout=min(cfg.timeout, 4.0))
            if not candidate:
                continue
            live_entry = live_by_host.get(sub)
            body = live_entry.get("body_snippet", "") if live_entry else ""
            confirmed = candidate["body_fingerprint"] in body
            candidate["status"] = "confirmed" if confirmed else "potential_dangling_cname"
            takeover_candidates.append(
                {k: v for k, v in candidate.items() if k != "body_fingerprint"}
            )

    clean_live = [
        {k: v for k, v in item.items() if k != "body_snippet"} for item in live_hosts
    ]

    data = {
        "domain": domain,
        "total_subdomains": len(sorted_subs),
        "subdomains": sorted_subs,
        "sources": {k: len(v) for k, v in sources.items()},
        "live_hosts": clean_live,
        "takeover_candidates": takeover_candidates,
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Subdomain Enumeration: {pal.reset}{domain}")
        for src, count in data["sources"].items():
            print(f"{pal.cyan}[*] {src}: {pal.reset}{count} found")
        print(f"{pal.green}[+] Total Unique Subdomains: {pal.reset}{len(sorted_subs)}")
        for sub in sorted_subs[:50]:
            print(f"    {sub}")
        if len(sorted_subs) > 50:
            print(f"    ... ({len(sorted_subs) - 50} more)")
        if clean_live:
            print(f"\n{pal.green}[+] Live Subdomain Hosts ({len(clean_live)}):{pal.reset}")
            for host in clean_live[:30]:
                print(
                    f"    [{host['status']}] {host['url']}"
                    + (f" - {host['title']}" if host["title"] else "")
                )
        for cand in takeover_candidates:
            print(
                f"{pal.red}[!] Subdomain Takeover ({cand['status']}): "
                f"{cand['subdomain']} -> {cand['cname']} ({cand['service']}){pal.reset}"
            )

    if report:
        report.add_section("subdomains", data)
        for cand in takeover_candidates:
            sev = "high" if cand["status"] == "confirmed" else "medium"
            report.add_finding(
                "subdomains",
                f"Subdomain takeover risk on {cand['subdomain']} ({cand['service']})",
                severity=sev,
                detail=f"CNAME points to {cand['cname']} ({cand['status']}).",
                evidence=cand["subdomain"],
            )

    return data
