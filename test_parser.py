"""Unit tests for the SSH log parser.   Run:  python -m unittest discover tests"""

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from parser.ssh_parser import parse_file, parse_line  # noqa: E402


class TestParseLine(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Oct 30 10:15:01 web01 sshd[1234]: Failed password for root "
                       "from 203.0.113.5 port 52211 ssh2", 2026)
        self.assertEqual(e["timestamp"], datetime(2026, 10, 30, 10, 15, 1))
        self.assertEqual(e["username"], "root")
        self.assertEqual(e["ip_address"], "203.0.113.5")
        self.assertEqual(e["event_type"], "FAILED_PASSWORD")
        self.assertEqual(e["status"], "FAILED")
        self.assertEqual(e["hostname"], "web01")

    def test_failed_invalid_user(self):
        e = parse_line("Oct  3 01:02:03 web01 sshd[9]: Failed password for invalid user "
                       "oracle from 45.33.12.9 port 4000 ssh2", 2026)
        self.assertEqual(e["username"], "oracle")
        self.assertEqual(e["event_type"], "FAILED_INVALID_USER")
        self.assertEqual(e["severity"], "MEDIUM")
        self.assertEqual(e["timestamp"].day, 3)

    def test_accepted_publickey(self):
        e = parse_line("Oct 30 09:00:00 web01 sshd[1]: Accepted publickey for alice "
                       "from 192.168.1.20 port 50000 ssh2: RSA SHA256:abc", 2026)
        self.assertEqual(e["status"], "SUCCESS")
        self.assertEqual(e["event_type"], "ACCEPTED_PUBLICKEY")

    def test_invalid_user_line_is_info(self):
        e = parse_line("Oct 30 09:00:00 web01 sshd[1]: Invalid user test from "
                       "45.33.12.9 port 4444", 2026)
        self.assertEqual(e["event_type"], "INVALID_USER")
        self.assertEqual(e["status"], "INFO")

    def test_iso_timestamp(self):
        e = parse_line("2026-10-30T10:15:01.123456+06:00 web01 sshd[55]: Failed password "
                       "for root from 2001:db8::1 port 22 ssh2")
        self.assertEqual(e["timestamp"], datetime(2026, 10, 30, 10, 15, 1))
        self.assertEqual(e["ip_address"], "2001:db8::1")

    def test_irrelevant_lines_are_skipped(self):
        for line in [
            "",
            "Oct 30 06:25:01 web01 CRON[1]: pam_unix(cron:session): session opened for user root",
            "Oct 30 09:00:01 web01 sshd[1]: pam_unix(sshd:session): session opened for user alice",
            "Oct 30 09:00:01 web01 sshd[1]: Received disconnect from 1.2.3.4 port 5:11: bye",
            "Oct 30 09:00:01 web01 sshd[1]: Failed password for root from not_an_ip port 22 ssh2",
            "random garbage line",
        ]:
            self.assertIsNone(parse_line(line, 2026), line)

    def test_same_line_same_hash(self):
        line = "Oct 30 10:15:01 web01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
        self.assertEqual(parse_line(line, 2026)["raw_hash"], parse_line(line, 2026)["raw_hash"])


class TestParseFile(unittest.TestCase):
    def test_sample_file(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "logs", "sample_auth.log")
        entries, stats = parse_file(path, 2026)
        self.assertGreater(stats["parsed"], 50)
        self.assertEqual(stats["parsed"] + stats["skipped"], stats["total"])
        self.assertTrue(all(e["timestamp"].year == 2026 for e in entries))

    def test_year_rollover(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as f:
            f.write("Dec 31 23:59:00 h sshd[1]: Failed password for root from 1.1.1.1 port 1 ssh2\n")
            f.write("Jan  1 00:01:00 h sshd[2]: Failed password for root from 1.1.1.1 port 1 ssh2\n")
        try:
            entries, _ = parse_file(f.name, 2025)
            self.assertEqual(entries[0]["timestamp"].year, 2025)
            self.assertEqual(entries[1]["timestamp"].year, 2026)
        finally:
            os.remove(f.name)


if __name__ == "__main__":
    unittest.main()
