"""Shared HTTP session and rate-limited request helper."""

import threading
import time
from typing import Any, Optional

import requests

from .config import ScanConfig

_rate_lock = threading.Lock()
_last_request_ts = 0.0


def build_session(config: Optional[ScanConfig] = None) -> requests.Session:
    """Create a configured requests.Session with user-agent, proxy, and SSL settings."""
    cfg = config or ScanConfig()
    session = requests.Session()
    session.headers.update({"User-Agent": cfg.user_agent})
    if cfg.proxies:
        session.proxies.update(cfg.proxies)
    session.verify = cfg.verify_ssl
    return session


def _apply_rate_limit(rate_limit: float) -> None:
    """Sleep if needed to respect `rate_limit` seconds between requests."""
    global _last_request_ts
    if rate_limit <= 0:
        return
    with _rate_lock:
        now = time.monotonic()
        elapsed = now - _last_request_ts
        if elapsed < rate_limit:
            time.sleep(rate_limit - elapsed)
        _last_request_ts = time.monotonic()


def safe_request(
    session: requests.Session,
    method: str,
    url: str,
    config: Optional[ScanConfig] = None,
    **kwargs: Any,
) -> Optional[requests.Response]:
    """Execute an HTTP request with optional rate-limiting and default timeout."""
    cfg = config or ScanConfig()
    _apply_rate_limit(cfg.rate_limit)
    kwargs.setdefault("timeout", cfg.timeout)
    kwargs.setdefault("verify", cfg.verify_ssl)
    try:
        return session.request(method, url, **kwargs)
    except requests.RequestException:
        return None
