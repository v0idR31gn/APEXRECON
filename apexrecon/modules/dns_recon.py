"""DNS enumeration, reverse DNS, and shared DNS / reverse IP lookup."""

import socket
from typing import Any, Dict, List, Optional

import dns.resolver

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

RECORD_TYPES = ("A", "AAAA", "CAA", "CNAME", "MX", "NS", "SOA", "TXT")


def enumerate_dns(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Query DNS record types for `target.host` using dnspython's `resolve()`."""
    cfg = config or ScanConfig()
    pal = palette or Palette()

    resolver = dns.resolver.Resolver()
    resolver.nameservers = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]
    resolver.timeout = cfg.timeout
    resolver.lifetime = cfg.timeout

    records: Dict[str, List[str]] = {}
    for rtype in RECORD_TYPES:
        try:
            answers = resolver.resolve(target.host, rtype)
            records[rtype] = [str(ans) for ans in answers]
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
            continue
        except Exception:
            continue

    result = {"domain": target.host, "records": records}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] DNS Enumeration: {pal.reset}{target.host}")
        if records:
            for rtype, values in records.items():
                for val in values:
                    print(f"{pal.green}[+] {pal.cyan}{rtype}: {pal.reset}{val}")
        else:
            print(f"{pal.red}[-] No DNS records found.{pal.reset}")

    if report:
        report.add_section("dns", result)

    return result


def reverse_dns_lookup(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Perform Reverse DNS using socket PTR lookup and HackerTarget fallback."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    try:
        ip_addr = target.host if target.is_ip else socket.gethostbyname(target.host)
    except socket.gaierror as exc:
        err = {"error": str(exc)}
        if report:
            report.add_section("reverse_dns", err)
        return err

    ptr_hosts: List[str] = []
    try:
        hostname, aliases, _ = socket.gethostbyaddr(ip_addr)
        ptr_hosts = [h for h in [hostname, *aliases] if h]
    except socket.herror:
        pass

    api_lines: List[str] = []
    resp = safe_request(
        session,
        "GET",
        f"https://api.hackertarget.com/reversedns/?q={ip_addr}",
        config=cfg,
    )
    if resp and resp.status_code == 200 and "error" not in resp.text.lower():
        api_lines = [line.strip() for line in resp.text.splitlines() if line.strip()]

    data = {"ip": ip_addr, "ptr": ptr_hosts, "hackertarget": api_lines}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Reverse DNS: {pal.reset}{ip_addr}")
        for host in ptr_hosts:
            print(f"{pal.green}[+] {pal.cyan}PTR: {pal.reset}{host}")
        for line in api_lines:
            print(f"{pal.green}[+] {pal.cyan}API: {pal.reset}{line}")

    if report:
        report.add_section("reverse_dns", data)

    return data


def shared_dns_and_reverse_ip(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Query shared DNS servers and reverse IP domain neighbors via HackerTarget."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    shared_dns: List[str] = []
    resp_shared = safe_request(
        session,
        "GET",
        f"https://api.hackertarget.com/findshareddns/?q={target.host}",
        config=cfg,
    )
    if resp_shared and resp_shared.status_code == 200 and "error" not in resp_shared.text.lower():
        shared_dns = [line.strip() for line in resp_shared.text.splitlines() if line.strip()]

    reverse_ip: List[str] = []
    resp_revip = safe_request(
        session,
        "GET",
        f"https://api.hackertarget.com/reverseiplookup/?q={target.host}",
        config=cfg,
    )
    if resp_revip and resp_revip.status_code == 200 and "error" not in resp_revip.text.lower():
        reverse_ip = [line.strip() for line in resp_revip.text.splitlines() if line.strip()]

    data = {
        "target": target.host,
        "shared_dns_domains": shared_dns,
        "reverse_ip_neighbors": reverse_ip,
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Shared DNS & Reverse IP Neighbors: {pal.reset}{target.host}")
        if shared_dns:
            print(f"{pal.green}[+] Shared DNS ({len(shared_dns)}):{pal.reset}")
            for d in shared_dns[:25]:
                print(f"    {d}")
        if reverse_ip:
            print(f"{pal.green}[+] Reverse IP Neighbors ({len(reverse_ip)}):{pal.reset}")
            for d in reverse_ip[:25]:
                print(f"    {d}")

    if report:
        report.add_section("shared_dns_reverse_ip", data)

    return data
