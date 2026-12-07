"""Lightweight optional dependency stubs for offline/minimal test environments."""

import sys
import types


def install_missing_stubs() -> None:
    """Install minimal module stubs only for third-party libs absent in the test env."""
    if "requests" not in sys.modules:
        try:
            import requests  # noqa: F401
        except ImportError:
            req_mod = types.ModuleType("requests")

            class RequestException(Exception):
                pass

            class Response:
                status_code = 200
                text = ""
                content = b""
                headers = {}
                url = ""

            class Session:
                def __init__(self) -> None:
                    self.headers = {}
                    self.proxies = {}
                    self.verify = True

                def request(self, *args, **kwargs):
                    raise RequestException("Stubbed requests.Session")

            req_mod.RequestException = RequestException
            req_mod.Response = Response
            req_mod.Session = Session
            req_mod.get = lambda *args, **kwargs: None
            sys.modules["requests"] = req_mod

    if "whois" not in sys.modules:
        try:
            import whois  # noqa: F401
        except ImportError:
            whois_mod = types.ModuleType("whois")
            whois_mod.whois = lambda domain: {"domain_name": domain}
            sys.modules["whois"] = whois_mod

    if "dns" not in sys.modules:
        try:
            import dns.resolver  # noqa: F401
        except ImportError:
            dns_mod = types.ModuleType("dns")
            resolver_mod = types.ModuleType("dns.resolver")

            class NXDOMAIN(Exception):
                pass

            class NoAnswer(Exception):
                pass

            class Timeout(Exception):
                pass

            class Resolver:
                def __init__(self) -> None:
                    self.nameservers = []
                    self.timeout = 5
                    self.lifetime = 5

                def resolve(self, *args, **kwargs):
                    return []

            resolver_mod.NXDOMAIN = NXDOMAIN
            resolver_mod.NoAnswer = NoAnswer
            resolver_mod.Timeout = Timeout
            resolver_mod.Resolver = Resolver
            dns_mod.resolver = resolver_mod
            sys.modules["dns"] = dns_mod
            sys.modules["dns.resolver"] = resolver_mod

    if "bs4" not in sys.modules:
        try:
            import bs4  # noqa: F401
        except ImportError:
            bs4_mod = types.ModuleType("bs4")

            class BeautifulSoup:
                def __init__(self, *args, **kwargs) -> None:
                    pass

                def find_all(self, *args, **kwargs):
                    return []

                def find(self, *args, **kwargs):
                    return None

            bs4_mod.BeautifulSoup = BeautifulSoup
            sys.modules["bs4"] = bs4_mod

    if "aiohttp" not in sys.modules:
        try:
            import aiohttp  # noqa: F401
        except ImportError:
            aio_mod = types.ModuleType("aiohttp")

            class _DummyObj:
                def __init__(self, *args, **kwargs) -> None:
                    pass

            aio_mod.ClientSession = _DummyObj
            aio_mod.TCPConnector = _DummyObj
            aio_mod.ClientTimeout = _DummyObj
            sys.modules["aiohttp"] = aio_mod

    if "tqdm" not in sys.modules:
        try:
            import tqdm  # noqa: F401
        except ImportError:
            tqdm_mod = types.ModuleType("tqdm")

            class _Tqdm:
                def __init__(self, iterable=None, *args, **kwargs) -> None:
                    self.iterable = iterable

                def __iter__(self):
                    return iter(self.iterable or [])

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return False

                def update(self, n=1):
                    pass

            tqdm_mod.tqdm = _Tqdm
            sys.modules["tqdm"] = tqdm_mod
