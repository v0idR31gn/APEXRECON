"""IP geolocation, ASN, ISP, and hosting/proxy intelligence."""

import socket
from typing import Any, Dict, Optional

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.http_client import build_session, safe_request
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def lookup_ip_info(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Fetch geolocation, ASN, ISP, and hosting flags for `target`."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    session = build_session(cfg)

    try:
        ip_addr = target.host if target.is_ip else socket.gethostbyname(target.host)
    except socket.gaierror as exc:
        err = {"error": f"DNS resolution failed: {exc}"}
        if not cfg.quiet:
            print(f"{pal.red}[-] IP lookup failed: {err['error']}{pal.reset}")
        if report:
            report.add_section("ip_lookup", err)
        return err

    data: Dict[str, Any] = {"ip": ip_addr}
    resp = safe_request(
        session,
        "GET",
        f"https://ipwho.is/{ip_addr}",
        config=cfg,
    )
    if resp and resp.status_code == 200:
        payload = resp.json()
        if payload.get("success", True):
            conn = payload.get("connection") or {}
            data.update(
                {
                    "continent": payload.get("continent"),
                    "country": payload.get("country"),
                    "country_code": payload.get("country_code"),
                    "region": payload.get("region"),
                    "city": payload.get("city"),
                    "postal": payload.get("postal"),
                    "timezone": (payload.get("timezone") or {}).get("id"),
                    "latitude": payload.get("latitude"),
                    "longitude": payload.get("longitude"),
                    "asn": conn.get("asn"),
                    "org": conn.get("org"),
                    "isp": conn.get("isp"),
                    "domain": conn.get("domain"),
                    "source": "ipwho.is",
                }
            )
    if "country" not in data:
        fallback = safe_request(
            session,
            "GET",
            f"http://ip-api.com/json/{ip_addr}?fields=status,message,continent,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
            config=cfg,
        )
        if fallback and fallback.status_code == 200:
            payload = fallback.json()
            if payload.get("status") == "success":
                data.update(
                    {
                        "continent": payload.get("continent"),
                        "country": payload.get("country"),
                        "country_code": payload.get("countryCode"),
                        "region": payload.get("regionName"),
                        "city": payload.get("city"),
                        "postal": payload.get("zip"),
                        "timezone": payload.get("timezone"),
                        "latitude": payload.get("lat"),
                        "longitude": payload.get("lon"),
                        "asn": payload.get("as"),
                        "org": payload.get("org"),
                        "isp": payload.get("isp"),
                        "reverse": payload.get("reverse"),
                        "proxy": payload.get("proxy"),
                        "hosting": payload.get("hosting"),
                        "mobile": payload.get("mobile"),
                        "source": "ip-api.com",
                    }
                )

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] IP Lookup: {pal.reset}{target.host}")
        for key, value in data.items():
            if value not in (None, ""):
                print(f"{pal.green}[+] {pal.cyan}{key}: {pal.reset}{value}")

    if report:
        report.add_section("ip_lookup", data)
        if data.get("hosting"):
            report.add_finding(
                "ip_lookup",
                "Target IP hosted in cloud/datacenter infrastructure",
                severity="info",
                detail=f"ASN/Org: {data.get('org') or data.get('isp') or 'Unknown'}",
                evidence=ip_addr,
            )

    return data
