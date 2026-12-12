"""Defensive network and web security audit checks using Python standard library."""

from __future__ import annotations

import concurrent.futures
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

SECURITY_HEADERS: Dict[str, Tuple[int, str]] = {
    "strict-transport-security": (
        20,
        "Enable HSTS (e.g., Strict-Transport-Security: max-age=31536000; includeSubDomains) to prevent downgrade attacks.",
    ),
    "content-security-policy": (
        25,
        "Add a Content-Security-Policy header to mitigate XSS and data injection.",
    ),
    "x-content-type-options": (
        15,
        "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
    ),
    "x-frame-options": (
        15,
        "Set X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) to prevent clickjacking.",
    ),
    "referrer-policy": (
        10,
        "Set Referrer-Policy (e.g., strict-origin-when-cross-origin) to avoid leaking URLs.",
    ),
    "permissions-policy": (
        10,
        "Define Permissions-Policy to restrict browser features (camera, microphone, geolocation).",
    ),
    "cross-origin-opener-policy": (
        5,
        "Consider setting Cross-Origin-Opener-Policy: same-origin for cross-origin isolation.",
    ),
}

LEAKY_HEADERS = ("server", "x-powered-by", "x-aspnet-version")

COMMON_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    6379: "Redis",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def _score_to_grade(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def evaluate_headers(headers: Dict[str, str], final_url: str, status_code: int) -> Dict[str, Any]:
    """Pure scoring logic for HTTP security headers (easy to test offline)."""
    lowered = {k.lower(): v for k, v in headers.items()}
    score = 0
    present: Dict[str, str] = {}
    missing: List[Dict[str, str]] = []

    for header, (weight, advice) in SECURITY_HEADERS.items():
        if header in lowered and lowered[header].strip():
            score += weight
            present[header] = lowered[header].strip()
        else:
            missing.append({"header": header, "recommendation": advice})

    disclosures: Dict[str, str] = {}
    for leaky in LEAKY_HEADERS:
        if leaky in lowered and lowered[leaky].strip():
            disclosures[leaky] = lowered[leaky].strip()

    if disclosures:
        score = max(0, score - 5)

    return {
        "url": final_url,
        "status_code": status_code,
        "score": score,
        "grade": _score_to_grade(score),
        "present_headers": present,
        "missing_headers": missing,
        "information_disclosure": disclosures,
    }


def audit_http_headers(url: str, timeout: float = 8.0) -> Dict[str, Any]:
    """Fetch HTTP response headers for `url` and score defensive header posture."""
    normalized = url if url.startswith(("http://", "https://")) else f"https://{url}"
    req = urllib.request.Request(
        normalized,
        method="GET",
        headers={"User-Agent": "NetAudit/0.1 (+https://github.com/netaudit)"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw_headers = dict(resp.headers.items())
            return evaluate_headers(raw_headers, resp.geturl(), resp.status)
    except urllib.error.HTTPError as err:
        raw_headers = dict(err.headers.items()) if err.headers else {}
        return evaluate_headers(raw_headers, err.geturl(), err.code)


def audit_tls(host: str, port: int = 443, timeout: float = 8.0) -> Dict[str, Any]:
    """Inspect TLS protocol version, cipher suite, and X.509 certificate validity."""
    clean_host = host.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    ctx = ssl.create_default_context()

    with socket.create_connection((clean_host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
            cert = ssock.getpeercert()
            protocol = ssock.version() or "Unknown"
            cipher_name, cipher_proto, cipher_bits = ssock.cipher() or ("Unknown", "Unknown", 0)

    not_after_str = cert.get("notAfter", "")
    not_before_str = cert.get("notBefore", "")
    days_remaining: Optional[int] = None
    if not_after_str:
        expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (expires_at - datetime.now(timezone.utc)).days

    subject = dict(item[0] for item in cert.get("subject", ()))
    issuer = dict(item[0] for item in cert.get("issuer", ()))
    sans = [value for kind, value in cert.get("subjectAltName", ()) if kind == "DNS"]

    warnings: List[str] = []
    if protocol in ("TLSv1", "TLSv1.1", "SSLv3", "SSLv2"):
        warnings.append(f"Deprecated TLS protocol negotiated: {protocol}")
    if days_remaining is not None:
        if days_remaining < 0:
            warnings.append(f"Certificate expired {abs(days_remaining)} day(s) ago.")
        elif days_remaining <= 30:
            warnings.append(f"Certificate expires soon ({days_remaining} day(s) remaining).")

    return {
        "host": clean_host,
        "port": port,
        "protocol": protocol,
        "cipher": {
            "name": cipher_name,
            "protocol": cipher_proto,
            "bits": cipher_bits,
        },
        "subject_cn": subject.get("commonName", ""),
        "issuer_cn": issuer.get("commonName", issuer.get("organizationName", "")),
        "not_before": not_before_str,
        "not_after": not_after_str,
        "days_remaining": days_remaining,
        "san_count": len(sans),
        "sans_preview": sans[:10],
        "warnings": warnings,
    }


def _doh_query(domain: str, record_type: str, timeout: float = 6.0) -> List[str]:
    """Query DNS records using Cloudflare DNS-over-HTTPS JSON API."""
    params = urllib.parse.urlencode({"name": domain, "type": record_type})
    req = urllib.request.Request(
        f"https://cloudflare-dns.com/dns-query?{params}",
        headers={"Accept": "application/dns-json", "User-Agent": "NetAudit/0.1"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    answers = payload.get("Answer") or []
    return [str(ans.get("data", "")).strip('"') for ans in answers if ans.get("data")]


def audit_dns_security(domain: str, timeout: float = 6.0) -> Dict[str, Any]:
    """Audit defensive DNS & email-spoofing controls (SPF, DMARC, CAA, MX, A/AAAA)."""
    clean_domain = domain.replace("https://", "").replace("http://", "").split("/")[0].lower()

    a_records = _doh_query(clean_domain, "A", timeout=timeout)
    aaaa_records = _doh_query(clean_domain, "AAAA", timeout=timeout)
    mx_records = _doh_query(clean_domain, "MX", timeout=timeout)
    txt_records = _doh_query(clean_domain, "TXT", timeout=timeout)
    dmarc_records = _doh_query(f"_dmarc.{clean_domain}", "TXT", timeout=timeout)
    caa_records = _doh_query(clean_domain, "CAA", timeout=timeout)

    spf = [r for r in txt_records if r.lower().startswith("v=spf1")]
    dmarc = [r for r in dmarc_records if r.lower().startswith("v=dmarc1")]

    findings: List[str] = []
    if not spf:
        findings.append("Missing SPF record (v=spf1) — domain is more vulnerable to email spoofing.")
    if not dmarc:
        findings.append("Missing DMARC record at _dmarc.<domain> — add p=quarantine or p=reject.")
    elif any("p=none" in r.lower() for r in dmarc):
        findings.append("DMARC policy is set to p=none (monitoring only); consider p=quarantine or p=reject.")
    if not caa_records:
        findings.append("No CAA record found — consider restricting which CAs may issue certificates.")

    return {
        "domain": clean_domain,
        "a": a_records,
        "aaaa": aaaa_records,
        "mx": mx_records,
        "spf": spf,
        "dmarc": dmarc,
        "caa": caa_records,
        "findings": findings,
    }


def _check_single_port(host: str, port: int, timeout: float) -> Optional[Dict[str, Any]]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(min(timeout, 1.0))
            banner = ""
            try:
                raw = sock.recv(128)
                banner = raw.decode("utf-8", errors="ignore").strip().splitlines()[0] if raw else ""
            except OSError:
                banner = ""
            return {
                "port": port,
                "service": COMMON_PORTS.get(port, "unknown"),
                "state": "open",
                "banner": banner[:100],
            }
    except OSError:
        return None


def audit_ports(
    host: str,
    ports: Optional[Iterable[int]] = None,
    timeout: float = 1.0,
    max_workers: int = 32,
) -> Dict[str, Any]:
    """Concurrent TCP reachability audit for authorized self-checks."""
    clean_host = host.replace("https://", "").replace("http://", "").split("/")[0]
    port_list = sorted(set(ports if ports is not None else COMMON_PORTS.keys()))
    open_ports: List[Dict[str, Any]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=min(max_workers, max(1, len(port_list)))) as pool:
        futures = [pool.submit(_check_single_port, clean_host, p, timeout) for p in port_list]
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result is not None:
                open_ports.append(result)

    open_ports.sort(key=lambda item: item["port"])
    return {
        "host": clean_host,
        "scanned_count": len(port_list),
        "open_ports": open_ports,
    }
