"""SSL/TLS certificate inspection, SAN extraction, and expiry checks."""

from datetime import datetime, timezone
import socket
import ssl
from typing import Any, Dict, List, Optional

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def parse_cert_expiry_days(not_after: str) -> Optional[int]:
    """Parse OpenSSL `notAfter` timestamp and return remaining days."""
    if not not_after:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            expires = datetime.strptime(not_after, fmt).replace(tzinfo=timezone.utc)
            delta = expires - datetime.now(timezone.utc)
            return delta.days
        except ValueError:
            continue
    return None


def inspect_ssl_certificate(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Connect over TLS to inspect certificate subject, issuer, SANs, cipher, and expiry."""
    cfg = config or ScanConfig()
    pal = palette or Palette()
    port = target.port if target.port and target.scheme == "https" else 443

    context = ssl.create_default_context()
    try:
        with socket.create_connection((target.host, port), timeout=cfg.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=target.host) as ssock:
                cert = ssock.getpeercert() or {}
                tls_version = ssock.version()
                cipher = ssock.cipher()
    except Exception as exc:
        err = {"host": target.host, "port": port, "error": str(exc)}
        if not cfg.quiet:
            print(f"{pal.red}[-] SSL/TLS inspection failed: {exc}{pal.reset}")
        if report:
            report.add_section("ssl_tls", err)
            report.add_finding(
                "ssl_tls",
                "SSL/TLS connection or certificate validation failed",
                severity="medium",
                detail=str(exc),
                evidence=f"{target.host}:{port}",
            )
        return err

    subject = dict(x[0] for x in cert.get("subject", []))
    issuer = dict(x[0] for x in cert.get("issuer", []))
    sans: List[str] = [
        value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"
    ]
    not_before = cert.get("notBefore", "")
    not_after = cert.get("notAfter", "")
    days_remaining = parse_cert_expiry_days(not_after)

    data = {
        "host": target.host,
        "port": port,
        "tls_version": tls_version,
        "cipher": cipher[0] if cipher else None,
        "subject": subject,
        "issuer": issuer,
        "valid_from": not_before,
        "valid_until": not_after,
        "days_remaining": days_remaining,
        "san_domains": sans,
    }

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] SSL/TLS Certificate Info ({target.host}:{port}):{pal.reset}")
        print(f"{pal.green}[+] {pal.cyan}TLS Version: {pal.reset}{tls_version}")
        print(f"{pal.green}[+] {pal.cyan}Cipher:      {pal.reset}{data['cipher']}")
        print(f"{pal.green}[+] {pal.cyan}Subject:     {pal.reset}{subject}")
        print(f"{pal.green}[+] {pal.cyan}Issuer:      {pal.reset}{issuer}")
        print(f"{pal.green}[+] {pal.cyan}Valid From:  {pal.reset}{not_before}")
        print(f"{pal.green}[+] {pal.cyan}Valid Until: {pal.reset}{not_after} ({days_remaining} days left)")
        if sans:
            print(f"{pal.green}[+] {pal.cyan}SAN Domains ({len(sans)}): {pal.reset}{', '.join(sans[:15])}")

    if report:
        report.add_section("ssl_tls", data)
        if days_remaining is not None and days_remaining < 30:
            sev = "high" if days_remaining <= 0 else "medium"
            report.add_finding(
                "ssl_tls",
                "SSL certificate expired or expiring soon",
                severity=sev,
                detail=f"Certificate expires in {days_remaining} days ({not_after}).",
                evidence=f"{target.host}:{port}",
            )
        if tls_version in {"TLSv1", "TLSv1.1", "SSLv3"}:
            report.add_finding(
                "ssl_tls",
                f"Deprecated TLS protocol negotiated: {tls_version}",
                severity="high",
                detail="Upgrade server configuration to TLS 1.2 or TLS 1.3.",
                evidence=f"{target.host}:{port}",
            )

    return data
