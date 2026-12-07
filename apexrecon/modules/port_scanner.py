"""Asynchronous TCP port scanner with flexible port profiles and banner grabbing."""

import asyncio
import socket
from typing import Any, Dict, List, Optional

from tqdm import tqdm

from ..core.colors import Palette
from ..core.config import ScanConfig
from ..core.reporter import ReconReport
from ..core.target import TargetInfo

TOP_100_PORTS: List[int] = [
    20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 88, 110, 111, 119, 123, 135, 137, 138,
    139, 143, 161, 162, 179, 194, 389, 443, 445, 464, 465, 500, 514, 515, 520,
    543, 544, 548, 554, 587, 631, 636, 873, 902, 990, 993, 995, 1025, 1026, 1080,
    1194, 1433, 1434, 1521, 1723, 1883, 2049, 2082, 2083, 2086, 2087, 2095, 2096,
    2181, 2222, 2375, 2376, 3000, 3128, 3306, 3389, 3690, 4443, 4444, 5000, 5001, 5432,
    5672, 5900, 5984, 6379, 6443, 7001, 7070, 7474, 8000, 8008, 8080, 8081, 8443,
    8888, 9000, 9042, 9090, 9200, 9300, 9418, 10000, 11211, 15672, 27017, 50000,
]


def parse_port_spec(spec: str) -> List[int]:
    """Parse a port profile (`top100`, `top1000`, `all`) or range list (`80,443,8000-8010`)."""
    cleaned = (spec or "top100").strip().lower()
    if cleaned == "top100":
        return list(TOP_100_PORTS)
    if cleaned == "top1000":
        return sorted(set(TOP_100_PORTS) | set(range(1, 1025)))
    if cleaned == "all":
        return list(range(1, 65536))

    ports: set[int] = set()
    for token in cleaned.split(","):
        token = token.strip()
        if not token:
            continue
        if "-" in token:
            start_str, end_str = token.split("-", 1)
            start_p = int(start_str)
            end_p = int(end_str)
            if not (1 <= start_p <= end_p <= 65535):
                raise ValueError(f"Invalid port range: {token}")
            ports.update(range(start_p, end_p + 1))
        else:
            port = int(token)
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of range (1-65535): {port}")
            ports.add(port)

    if not ports:
        raise ValueError(f"No valid ports parsed from {spec!r}")
    return sorted(ports)


def get_service_name(port: int) -> str:
    """Return standard TCP service name or 'unknown'."""
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


async def _grab_banner(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    port: int,
    host: str,
    timeout: float,
) -> str:
    try:
        if port in {80, 8000, 8008, 8080, 8081, 8888}:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", errors="ignore"))
            await writer.drain()
        raw = await asyncio.wait_for(reader.read(256), timeout=min(timeout, 1.0))
        text = raw.decode("utf-8", errors="ignore").strip()
        return text.splitlines()[0][:120] if text else ""
    except Exception:
        return ""


async def _scan_port(
    semaphore: asyncio.Semaphore,
    host: str,
    port: int,
    timeout: float,
    grab_banners: bool,
    pbar: tqdm,
) -> Optional[Dict[str, Any]]:
    async with semaphore:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=timeout
            )
            banner = (
                await _grab_banner(reader, writer, port, host, timeout)
                if grab_banners
                else ""
            )
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
            return {
                "port": port,
                "protocol": "tcp",
                "state": "open",
                "service": get_service_name(port),
                "banner": banner,
            }
        except Exception:
            return None
        finally:
            pbar.update(1)


async def _run_port_scan_async(
    host: str,
    ports: List[int],
    concurrency: int,
    timeout: float,
    grab_banners: bool,
    quiet: bool,
) -> List[Dict[str, Any]]:
    semaphore = asyncio.Semaphore(max(1, min(concurrency, 500)))
    with tqdm(
        total=len(ports),
        desc="Port Scan",
        unit="port",
        disable=quiet,
        leave=False,
    ) as pbar:
        results = await asyncio.gather(
            *[
                _scan_port(semaphore, host, p, timeout, grab_banners, pbar)
                for p in ports
            ],
            return_exceptions=True,
        )
    open_ports = [r for r in results if isinstance(r, dict)]
    open_ports.sort(key=lambda x: x["port"])
    return open_ports


def scan_ports(
    target: TargetInfo,
    config: Optional[ScanConfig] = None,
    palette: Optional[Palette] = None,
    report: Optional[ReconReport] = None,
    grab_banners: bool = True,
) -> Dict[str, Any]:
    """Scan TCP ports according to `config.port_spec` with optional banner grabbing."""
    cfg = config or ScanConfig()
    pal = palette or Palette()

    try:
        ports = parse_port_spec(cfg.port_spec)
    except ValueError as exc:
        err = {"error": str(exc)}
        if not cfg.quiet:
            print(f"{pal.red}[-] {exc}{pal.reset}")
        if report:
            report.add_section("port_scan", err)
        return err

    if not cfg.quiet:
        print(f"\n{pal.yellow}[~] Port Scan on {target.host} ({len(ports)} ports, spec='{cfg.port_spec}'):{pal.reset}")

    loop = asyncio.new_event_loop()
    try:
        open_ports = loop.run_until_complete(
            _run_port_scan_async(
                target.host,
                ports,
                concurrency=max(cfg.threads, 100),
                timeout=min(cfg.timeout, 1.5),
                grab_banners=grab_banners,
                quiet=cfg.quiet,
            )
        )
    finally:
        loop.close()

    data = {
        "host": target.host,
        "port_spec": cfg.port_spec,
        "scanned_count": len(ports),
        "open_ports": open_ports,
    }

    if not cfg.quiet:
        if open_ports:
            print(f"{pal.yellow}PORT      STATE   SERVICE        BANNER{pal.reset}")
            for entry in open_ports:
                banner_str = entry["banner"] or "-"
                print(
                    f"{pal.cyan}{str(entry['port']).ljust(5)}/tcp  "
                    f"{pal.green}open    "
                    f"{pal.reset}{entry['service'].ljust(14)} {banner_str}"
                )
        else:
            print(f"{pal.yellow}[-] No open ports detected in selected range.{pal.reset}")

    if report:
        report.add_section("port_scan", data)
        sensitive_ports = {21, 23, 445, 3306, 3389, 5432, 6379, 27017}
        for entry in open_ports:
            if entry["port"] in sensitive_ports:
                report.add_finding(
                    "port_scan",
                    f"Sensitive service port exposed: {entry['port']}/tcp ({entry['service']})",
                    severity="medium",
                    detail=entry["banner"] or "Service port reachable from network.",
                    evidence=f"{target.host}:{entry['port']}",
                )

    return data
