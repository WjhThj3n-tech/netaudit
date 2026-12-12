"""Offline unit and CLI tests for NetAudit."""

from __future__ import annotations

import json
import socket
import sys
import threading
import unittest
from io import StringIO
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from netaudit.checks import audit_dns_security, audit_ports, evaluate_headers
from netaudit.cli import _parse_ports, main


class TestNetAudit(unittest.TestCase):
    def test_evaluate_headers_perfect_score(self) -> None:
        headers = {
            "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
            "Content-Security-Policy": "default-src 'self'",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "strict-origin-when-cross-origin",
            "Permissions-Policy": "geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
        }
        res = evaluate_headers(headers, "https://example.com", 200)
        self.assertEqual(res["score"], 100)
        self.assertEqual(res["grade"], "A+")
        self.assertEqual(res["missing_headers"], [])
        self.assertEqual(res["information_disclosure"], {})

    def test_evaluate_headers_missing_and_disclosure(self) -> None:
        headers = {
            "X-Content-Type-Options": "nosniff",
            "Server": "nginx/1.18.0",
            "X-Powered-By": "PHP/8.1",
        }
        res = evaluate_headers(headers, "https://insecure.example", 200)
        self.assertEqual(res["score"], 10)  # 15 - 5 disclosure penalty
        self.assertEqual(res["grade"], "F")
        self.assertIn("server", res["information_disclosure"])
        self.assertIn("x-powered-by", res["information_disclosure"])

    def test_parse_ports(self) -> None:
        self.assertEqual(_parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])
        with self.assertRaises(ValueError):
            _parse_ports("0")
        with self.assertRaises(ValueError):
            _parse_ports("70000")

    def test_audit_ports_against_local_socket(self) -> None:
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(1)

        def accept_once() -> None:
            try:
                conn, _ = server.accept()
                conn.sendall(b"SSH-2.0-TestBanner\r\n")
                conn.close()
            except OSError:
                pass

        thread = threading.Thread(target=accept_once, daemon=True)
        thread.start()
        try:
            res = audit_ports("127.0.0.1", ports=[port], timeout=1.0)
            self.assertEqual(res["scanned_count"], 1)
            self.assertEqual(len(res["open_ports"]), 1)
            self.assertEqual(res["open_ports"][0]["port"], port)
            self.assertIn("SSH-2.0-TestBanner", res["open_ports"][0]["banner"])
        finally:
            server.close()
            thread.join(timeout=1.0)

    def test_audit_dns_security_mocked(self) -> None:
        fake_records = {
            ("example.com", "A"): ["93.184.216.34"],
            ("example.com", "AAAA"): [],
            ("example.com", "MX"): ["10 mail.example.com."],
            ("example.com", "TXT"): ["v=spf1 -all"],
            ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=none"],
            ("example.com", "CAA"): [],
        }

        def fake_doh(domain: str, rtype: str, timeout: float = 6.0):
            return fake_records.get((domain, rtype), [])

        with patch("netaudit.checks._doh_query", side_effect=fake_doh):
            res = audit_dns_security("example.com")
        self.assertEqual(res["spf"], ["v=spf1 -all"])
        self.assertEqual(len(res["findings"]), 2)  # p=none + missing CAA

    def test_cli_headers_json(self) -> None:
        fake_result = evaluate_headers({"X-Frame-Options": "DENY"}, "https://example.com", 200)
        stdout = StringIO()
        with patch("netaudit.cli.audit_http_headers", return_value=fake_result), patch("sys.stdout", stdout):
            code = main(["headers", "https://example.com", "--json"])
        self.assertEqual(code, 0)
        parsed = json.loads(stdout.getvalue())
        self.assertEqual(parsed["score"], 15)


if __name__ == "__main__":
    unittest.main()
