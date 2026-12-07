"""Target parsing and DNS/HTTP reachability validation."""

from dataclasses import dataclass
import ipaddress
import socket
from typing import Optional
from urllib.parse import urlparse

import requests


@dataclass(frozen=True)
class TargetInfo:
    """Normalized representation of a recon target."""

    raw: str
    scheme: str
    host: str
    port: Optional[int]
    is_ip: bool
    scheme_explicit: bool

    @property
    def base_url(self) -> str:
        """Return base URL including non-default port if specified."""
        if self.port:
            return f"{self.scheme}://{self.host}:{self.port}"
        return f"{self.scheme}://{self.host}"

    @property
    def https_url(self) -> str:
        """Return HTTPS base URL (preserving explicit scheme when provided)."""
        scheme = self.scheme if self.scheme_explicit else "https"
        if self.port:
            return f"{scheme}://{self.host}:{self.port}"
        return f"{scheme}://{self.host}"

    @property
    def netloc(self) -> str:
        """Return host or host:port."""
        return f"{self.host}:{self.port}" if self.port else self.host


def is_ip_address(value: str) -> bool:
    """Return True if `value` is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def parse_target(raw_target: str) -> TargetInfo:
    """Parse a domain, IP, or URL into a normalized TargetInfo."""
    cleaned = raw_target.strip()
    if not cleaned:
        raise ValueError("Target cannot be empty.")

    scheme_explicit = "://" in cleaned
    candidate = cleaned if scheme_explicit else f"https://{cleaned}"
    parsed = urlparse(candidate)

    host = parsed.hostname
    if not host:
        raise ValueError(f"Could not extract hostname from target: {raw_target!r}")

    return TargetInfo(
        raw=raw_target.strip(),
        scheme=parsed.scheme or "https",
        host=host,
        port=parsed.port,
        is_ip=is_ip_address(host),
        scheme_explicit=scheme_explicit,
    )


def validate_target(
    target: TargetInfo,
    check_http: bool = False,
    timeout: float = 5.0,
    proxies: Optional[dict] = None,
    verify_ssl: bool = True,
) -> dict:
    """Validate target DNS/IP resolution and optionally probe HTTP reachability.

    Unlike legacy validation, any valid HTTP status code (including 301/302/403/401/404)
    is treated as reachable instead of aborting the scan.
    """
    resolved_ip = target.host
    if not target.is_ip:
        try:
            resolved_ip = socket.gethostbyname(target.host)
        except socket.gaierror as exc:
            raise ValueError(f"Could not resolve domain '{target.host}': {exc}") from exc

    http_status = None
    reachable_url = None
    if check_http:
        urls_to_try = [target.base_url]
        if not target.scheme_explicit:
            urls_to_try.append(f"http://{target.netloc}")
        for url in urls_to_try:
            try:
                resp = requests.get(
                    url,
                    timeout=timeout,
                    proxies=proxies,
                    verify=verify_ssl,
                    allow_redirects=False,
                )
                http_status = resp.status_code
                reachable_url = url
                break
            except requests.RequestException:
                continue

    return {
        "host": target.host,
        "resolved_ip": resolved_ip,
        "is_ip": target.is_ip,
        "http_status": http_status,
        "reachable_url": reachable_url,
    }
