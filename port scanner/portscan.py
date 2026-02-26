#!/usr/bin/env python3
"""
SimplePro Port Scanner (TCP + optional UDP)
- Fast TCP scan using ThreadPoolExecutor
- Optional UDP scan (best-effort)
- CIDR support for targets (single host recommended for starters)
- Output formats: text / json
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from typing import Iterable, List, Optional, Tuple


@dataclass
class ScanResult:
    host: str
    port: int
    proto: str
    state: str  # open / closed / filtered / open|filtered
    service: Optional[str] = None


def parse_ports(port_spec: str) -> List[int]:
    """
    Examples:
      "22"
      "22,80,443"
      "1-1024"
      "22,80,443,8000-8100"
    """
    ports: List[int] = []
    for part in port_spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            start = int(a.strip())
            end = int(b.strip())
            if start > end:
                start, end = end, start
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    # Deduplicate + sort
    ports = sorted(set(ports))
    # Validate range
    for p in ports:
        if p < 1 or p > 65535:
            raise ValueError(f"Invalid port: {p}")
    return ports


def iter_targets(target: str) -> Iterable[str]:
    """
    Accept:
      - single IP (e.g., 192.168.1.10)
      - hostname (e.g., example.com)
      - CIDR (e.g., 192.168.1.0/24)  [returns IPs]
    """
    target = target.strip()
    # If looks like CIDR, expand it
    try:
        net = ipaddress.ip_network(target, strict=False)
        for ip in net.hosts():
            yield str(ip)
        return
    except ValueError:
        pass

    # Single IP or hostname
    yield target


def guess_service(port: int, proto: str) -> Optional[str]:
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return None


def tcp_scan_one(host: str, port: int, timeout: float) -> ScanResult:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((host, port))
        if rc == 0:
            return ScanResult(host, port, "tcp", "open", guess_service(port, "tcp"))
        # connect_ex returns error codes; treat as closed/filtered
        # Most common: 111 (connection refused) => closed
        return ScanResult(host, port, "tcp", "closed", guess_service(port, "tcp"))
    except socket.timeout:
        return ScanResult(host, port, "tcp", "filtered", guess_service(port, "tcp"))
    except socket.gaierror:
        return ScanResult(host, port, "tcp", "error", None)
    except Exception:
        return ScanResult(host, port, "tcp", "error", None)
    finally:
        try:
            s.close()
        except Exception:
            pass


def udp_scan_one(host: str, port: int, timeout: float, payload: bytes) -> ScanResult:
    """
    UDP scanning is best-effort:
    - If we get a response: likely open
    - If we get ICMP port unreachable: closed (not always captured on all OS)
    - If no response: open|filtered
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(payload, (host, port))
        # If service replies, we consider it open
        data, _ = s.recvfrom(4096)
        if data:
            return ScanResult(host, port, "udp", "open", guess_service(port, "udp"))
        return ScanResult(host, port, "udp", "open|filtered", guess_service(port, "udp"))
    except socket.timeout:
        return ScanResult(host, port, "udp", "open|filtered", guess_service(port, "udp"))
    except ConnectionRefusedError:
        # Sometimes OS surfaces ICMP unreachable as ConnectionRefusedError
        return ScanResult(host, port, "udp", "closed", guess_service(port, "udp"))
    except socket.gaierror:
        return ScanResult(host, port, "udp", "error", None)
    except PermissionError:
        # On some systems, raw ICMP handling etc. may require privileges; but UDP sendto should be fine.
        return ScanResult(host, port, "udp", "error", None)
    except Exception:
        return ScanResult(host, port, "udp", "error", None)
    finally:
        try:
            s.close()
        except Exception:
            pass


def scan_host(
    host: str,
    ports: List[int],
    tcp: bool,
    udp: bool,
    workers: int,
    timeout: float,
    udp_payload: bytes,
) -> List[ScanResult]:
    results: List[ScanResult] = []

    jobs: List[Tuple[str, int, str]] = []
    if tcp:
        jobs.extend([(host, p, "tcp") for p in ports])
    if udp:
        jobs.extend([(host, p, "udp") for p in ports])

    with ThreadPoolExecutor(max_workers=workers) as ex:
        future_map = {}
        for h, p, proto in jobs:
            if proto == "tcp":
                fut = ex.submit(tcp_scan_one, h, p, timeout)
            else:
                fut = ex.submit(udp_scan_one, h, p, timeout, udp_payload)
            future_map[fut] = (h, p, proto)

        for fut in as_completed(future_map):
            results.append(fut.result())

    # Sort results for pretty output
    results.sort(key=lambda r: (r.host, r.proto, r.port))
    return results


def print_text(results: List[ScanResult], only_open: bool) -> None:
    current_host = None
    for r in results:
        if only_open and r.state not in ("open", "open|filtered"):
            continue
        if r.host != current_host:
            current_host = r.host
            print(f"\n== {r.host} ==")
        svc = f" ({r.service})" if r.service else ""
        print(f"{r.proto.upper():<4} {r.port:<5} {r.state:<13}{svc}")


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="portscan.py",
        description="Fast TCP/UDP Port Scanner (Python)",
    )
    ap.add_argument("target", help="Target host/IP or CIDR (e.g., 192.168.1.10 or 192.168.1.0/24)")
    ap.add_argument("-p", "--ports", default="1-1024", help='Ports, e.g. "22,80,443" or "1-1024"')
    ap.add_argument("--tcp", action="store_true", help="Scan TCP (default if neither --tcp nor --udp is set)")
    ap.add_argument("--udp", action="store_true", help="Scan UDP (best-effort)")
    ap.add_argument("-w", "--workers", type=int, default=200, help="Max concurrent workers (default: 200)")
    ap.add_argument("-t", "--timeout", type=float, default=0.6, help="Socket timeout seconds (default: 0.6)")
    ap.add_argument("--only-open", action="store_true", help="Show only open/open|filtered results")
    ap.add_argument("--json", dest="json_out", action="store_true", help="Output JSON")
    ap.add_argument("--udp-payload", default="hello", help="UDP payload string (default: hello)")
    args = ap.parse_args()

    ports = parse_ports(args.ports)

    # Default behavior: TCP scan if user didn't specify
    if not args.tcp and not args.udp:
        args.tcp = True

    all_results: List[ScanResult] = []
    targets = list(iter_targets(args.target))

    for host in targets:
        # Resolve early for nicer errors (optional)
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            print(f"[!] Could not resolve: {host}", file=sys.stderr)
            continue

        host_results = scan_host(
            host=host,
            ports=ports,
            tcp=args.tcp,
            udp=args.udp,
            workers=args.workers,
            timeout=args.timeout,
            udp_payload=args.udp_payload.encode("utf-8", errors="ignore"),
        )
        all_results.extend(host_results)

    if args.json_out:
        payload = [asdict(r) for r in all_results if (not args.only_open or r.state in ("open", "open|filtered"))]
        print(json.dumps(payload, indent=2))
    else:
        print_text(all_results, only_open=args.only_open)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
