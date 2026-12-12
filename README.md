# NetAudit

[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)](#installation)

**NetAudit** is a fast, zero-dependency Python CLI for **defensive network and web security auditing**. Built using only the Python standard library, it helps developers, sysadmins, and Information Security students quickly inspect defensive controls on their own domains and infrastructure.

## Features

- **HTTP Security Headers Audit (`headers`)** — Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, and `Cross-Origin-Opener-Policy`, flags server version disclosure (`Server`, `X-Powered-By`), and assigns a letter grade (`A+` to `F`) with remediation guidance.
- **TLS / X.509 Certificate Inspection (`tls`)** — Checks negotiated TLS protocol version (flags deprecated TLS 1.0/1.1), cipher suite strength, certificate issuer/subject, SANs, and expiration countdown.
- **DNS & Email Spoofing Hygiene (`dns`)** — Queries DNS-over-HTTPS (DoH) for `A`, `AAAA`, `MX`, `SPF` (`v=spf1`), `DMARC` (`_dmarc`), and `CAA` records to detect missing email/CA protections.
- **Concurrent TCP Service Reachability (`ports`)** — Lightweight multi-threaded TCP port & banner check for authorized self-audits.
- **Combined Security Posture Report (`report`)** — Runs `headers` + `tls` + `dns` together with clean terminal output or `--json` / `--output report.json` export.

---

## Installation

Requires **Python 3.9+** (zero external runtime dependencies):

```bash
git clone https://github.com/WjhThj3n-tech/netaudit.git
cd netaudit
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python -m netaudit --help
```

---

## Usage Examples

### 1. Audit HTTP security headers

```bash
netaudit headers https://example.com
netaudit headers https://example.com --json
```

### 2. Inspect TLS & certificate expiration

```bash
netaudit tls example.com
netaudit tls example.com --port 443 --json
```

### 3. Check DNS spoofing & CA controls (SPF, DMARC, CAA)

```bash
netaudit dns example.com
```

### 4. Check open TCP ports on an authorized host

```bash
netaudit ports 127.0.0.1 --ports 22,80,443,8000-8010
```

### 5. Generate a combined audit report

```bash
netaudit report example.com --output audit_report.json
```

---

## Running Tests

All unit tests run offline using Python's built-in `unittest`:

```bash
python -m unittest discover -s tests -v
```

---

## Responsible Use

This tool is intended strictly for defensive security auditing, education, and authorized testing of systems you own or have explicit permission to evaluate. See [SECURITY.md](SECURITY.md) for details.

## License

Released under the [MIT License](LICENSE).
