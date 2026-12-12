"""Command-line interface for NetAudit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .checks import (
    COMMON_PORTS,
    audit_dns_security,
    audit_http_headers,
    audit_ports,
    audit_tls,
)


def _parse_ports(spec: str) -> List[int]:
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            port = int(part)
            if not (1 <= port <= 65535):
                raise ValueError(f"Invalid port: {port}")
            ports.add(port)
    return sorted(ports)


def _emit(data: Dict[str, Any], as_json: bool, output_path: Optional[Path] = None) -> None:
    if output_path is not None:
        output_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Saved JSON report to {output_path}")
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))


def _print_headers_report(res: Dict[str, Any]) -> None:
    print(f"URL:    {res['url']} (HTTP {res['status_code']})")
    print(f"Score:  {res['score']}/100 (Grade {res['grade']})")
    print(f"Present ({len(res['present_headers'])}):")
    for name, val in res["present_headers"].items():
        print(f"  [OK]   {name}: {val[:90]}")
    if res["missing_headers"]:
        print(f"Missing ({len(res['missing_headers'])}):")
        for item in res["missing_headers"]:
            print(f"  [WARN] {item['header']} -> {item['recommendation']}")
    if res["information_disclosure"]:
        print("Information Disclosure:")
        for name, val in res["information_disclosure"].items():
            print(f"  [INFO] {name}: {val}")


def _print_tls_report(res: Dict[str, Any]) -> None:
    print(f"Host:       {res['host']}:{res['port']}")
    print(f"Protocol:   {res['protocol']}")
    print(f"Cipher:     {res['cipher']['name']} ({res['cipher']['bits']} bits)")
    print(f"Subject CN: {res['subject_cn']}")
    print(f"Issuer CN:  {res['issuer_cn']}")
    print(f"Expires:    {res['not_after']} ({res['days_remaining']} day(s) remaining)")
    if res["warnings"]:
        for warn in res["warnings"]:
            print(f"  [WARN] {warn}")
    else:
        print("  [OK]   No TLS/certificate hygiene warnings.")


def _print_dns_report(res: Dict[str, Any]) -> None:
    print(f"Domain: {res['domain']}")
    print(f"A:      {', '.join(res['a']) or 'none'}")
    print(f"MX:     {', '.join(res['mx']) or 'none'}")
    print(f"SPF:    {', '.join(res['spf']) or 'missing'}")
    print(f"DMARC:  {', '.join(res['dmarc']) or 'missing'}")
    print(f"CAA:    {', '.join(res['caa']) or 'none'}")
    if res["findings"]:
        print("Findings:")
        for item in res["findings"]:
            print(f"  [WARN] {item}")
    else:
        print("  [OK]   SPF, DMARC, and CAA controls are present.")


def _print_ports_report(res: Dict[str, Any]) -> None:
    print(f"Host: {res['host']} (scanned {res['scanned_count']} port(s))")
    if not res["open_ports"]:
        print("  No open TCP ports detected in the scanned list.")
        return
    for item in res["open_ports"]:
        banner = f" | banner: {item['banner']}" if item["banner"] else ""
        print(f"  [OPEN] {item['port']}/tcp ({item['service']}){banner}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netaudit",
        description="Zero-dependency CLI for defensive network & web security auditing.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)

    p_hdr = subparsers.add_parser("headers", help="Audit HTTP security headers and grade posture (A+ to F).")
    p_hdr.add_argument("url", help="Target URL or hostname (e.g., https://example.com).")
    p_hdr.add_argument("--timeout", type=float, default=8.0, help="Request timeout in seconds.")
    p_hdr.add_argument("--json", dest="as_json", action="store_true", help="Print output as JSON.")

    p_tls = subparsers.add_parser("tls", help="Inspect TLS version, cipher suite, and certificate expiration.")
    p_tls.add_argument("host", help="Target hostname.")
    p_tls.add_argument("--port", type=int, default=443, help="TLS port (default: 443).")
    p_tls.add_argument("--timeout", type=float, default=8.0, help="Socket timeout in seconds.")
    p_tls.add_argument("--json", dest="as_json", action="store_true", help="Print output as JSON.")

    p_dns = subparsers.add_parser("dns", help="Audit DNS security controls (SPF, DMARC, CAA, MX) via DoH.")
    p_dns.add_argument("domain", help="Target domain name (e.g., example.com).")
    p_dns.add_argument("--timeout", type=float, default=6.0, help="Query timeout in seconds.")
    p_dns.add_argument("--json", dest="as_json", action="store_true", help="Print output as JSON.")

    p_ports = subparsers.add_parser("ports", help="Check open TCP ports on an authorized host.")
    p_ports.add_argument("host", help="Authorized target hostname or IP.")
    p_ports.add_argument(
        "--ports",
        default=None,
        help="Comma-separated ports/ranges (e.g., 22,80,443,8000-8010). Defaults to common service ports.",
    )
    p_ports.add_argument("--timeout", type=float, default=1.0, help="Per-port timeout in seconds.")
    p_ports.add_argument("--json", dest="as_json", action="store_true", help="Print output as JSON.")

    p_rep = subparsers.add_parser("report", help="Run combined headers + TLS + DNS defensive audit.")
    p_rep.add_argument("host", help="Target hostname (e.g., example.com).")
    p_rep.add_argument("--timeout", type=float, default=8.0, help="Network timeout in seconds.")
    p_rep.add_argument("--output", type=Path, default=None, help="Write combined report to a JSON file.")
    p_rep.add_argument("--json", dest="as_json", action="store_true", help="Print output as JSON.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "headers":
            res = audit_http_headers(args.url, timeout=args.timeout)
            if args.as_json:
                _emit(res, as_json=True)
            else:
                _print_headers_report(res)
            return 0

        if args.command == "tls":
            res = audit_tls(args.host, port=args.port, timeout=args.timeout)
            if args.as_json:
                _emit(res, as_json=True)
            else:
                _print_tls_report(res)
            return 0

        if args.command == "dns":
            res = audit_dns_security(args.domain, timeout=args.timeout)
            if args.as_json:
                _emit(res, as_json=True)
            else:
                _print_dns_report(res)
            return 0

        if args.command == "ports":
            ports = _parse_ports(args.ports) if args.ports else list(COMMON_PORTS.keys())
            res = audit_ports(args.host, ports=ports, timeout=args.timeout)
            if args.as_json:
                _emit(res, as_json=True)
            else:
                _print_ports_report(res)
            return 0

        if args.command == "report":
            combined: Dict[str, Any] = {"target": args.host}
            for key, fn in (
                ("headers", lambda: audit_http_headers(args.host, timeout=args.timeout)),
                ("tls", lambda: audit_tls(args.host, timeout=args.timeout)),
                ("dns", lambda: audit_dns_security(args.host, timeout=args.timeout)),
            ):
                try:
                    combined[key] = fn()
                except Exception as exc:
                    combined[key] = {"error": str(exc)}

            _emit(combined, as_json=args.as_json, output_path=args.output)
            if not args.as_json:
                print("=== HTTP Security Headers ===")
                if "error" in combined["headers"]:
                    print(f"  Error: {combined['headers']['error']}")
                else:
                    _print_headers_report(combined["headers"])
                print("\n=== TLS / Certificate ===")
                if "error" in combined["tls"]:
                    print(f"  Error: {combined['tls']['error']}")
                else:
                    _print_tls_report(combined["tls"])
                print("\n=== DNS Security ===")
                if "error" in combined["dns"]:
                    print(f"  Error: {combined['dns']['error']}")
                else:
                    _print_dns_report(combined["dns"])
            return 0
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
