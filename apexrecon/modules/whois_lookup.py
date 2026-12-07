"""WHOIS registration intelligence lookup."""

from typing import Any, Dict, Optional

import whois

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.reporter import ReconReport
from ..core.target import TargetInfo


def _serialize(value: Any) -> Any:
    if isinstance(value, list):
        return [_serialize(v) for v in value]
    if hasattr(value, "isoformat"):
        return value.isoformat()
    return value


def perform_whois(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
) -> Dict[str, Any]:
    """Retrieve WHOIS registration metadata for `target`."""
    cfg = config or ScanConfig()
    pal = palette or Palette()

    try:
        record = whois.whois(target.host)
        raw_dict = dict(record) if hasattr(record, "items") else {"raw": str(record)}
        data = {k: _serialize(v) for k, v in raw_dict.items() if v is not None}
    except Exception as exc:
        data = {"error": str(exc)}

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] WHOIS Lookup: {pal.reset}{target.host}")
        if "error" in data:
            print(f"{pal.red}[-] WHOIS error: {data['error']}{pal.reset}")
        else:
            for key, val in data.items():
                print(f"{pal.green}[+] {pal.cyan}{key}: {pal.reset}{val}")

    if report:
        report.add_section("whois", data)

    return data
