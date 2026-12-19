"""Unit tests for detection rules R1, R2, R3 (no database needed)."""

import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection.engine import detect  # noqa: E402
from detection.rules import (  # noqa: E402
    rule_r1_brute_force, rule_r2_success_after_failures, rule_r3_multi_username)
from parser.ssh_parser import parse_file  # noqa: E402

T0 = datetime(2026, 10, 30, 10, 0, 0)


def log(seconds, ip, user="root", status="FAILED", event="FAILED_PASSWORD"):
    return {"log_time": T0 + timedelta(seconds=seconds), "ip_address": ip,
            "username": user, "status": status, "event_type": event}


class TestR1(unittest.TestCase):
    def test_six_failures_in_five_minutes_alerts(self):
        logs = [log(i * 30, "1.1.1.1") for i in range(6)]
        alerts = rule_r1_brute_force(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 6)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_exactly_five_failures_does_not_alert(self):
        logs = [log(i * 30, "1.1.1.1") for i in range(5)]
        self.assertEqual(rule_r1_brute_force(logs), [])

    def test_failures_spread_over_long_time_do_not_alert(self):
        logs = [log(i * 120, "1.1.1.1") for i in range(10)]   # one every 2 minutes
        self.assertEqual(rule_r1_brute_force(logs), [])

    def test_one_alert_per_burst(self):
        logs = [log(i * 10, "1.1.1.1") for i in range(20)]
        alerts = rule_r1_brute_force(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 20)

    def test_different_ips_are_separate(self):
        logs = [log(i * 10, "1.1.1.1") for i in range(3)] + \
               [log(i * 10, "2.2.2.2") for i in range(3)]
        self.assertEqual(rule_r1_brute_force(logs), [])


class TestR2(unittest.TestCase):
    def test_success_after_failures(self):
        logs = [log(i * 20, "3.3.3.3", "admin") for i in range(3)]
        logs.append(log(100, "3.3.3.3", "admin", "SUCCESS", "ACCEPTED_PASSWORD"))
        alerts = rule_r2_success_after_failures(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 3)
        self.assertEqual(alerts[0]["rule_id"], "R2")

    def test_single_typo_does_not_alert(self):
        logs = [log(0, "3.3.3.3", "bob"),
                log(10, "3.3.3.3", "bob", "SUCCESS", "ACCEPTED_PASSWORD")]
        self.assertEqual(rule_r2_success_after_failures(logs), [])

    def test_old_failures_are_ignored(self):
        logs = [log(i, "3.3.3.3") for i in range(5)]
        logs.append(log(3 * 3600, "3.3.3.3", "root", "SUCCESS", "ACCEPTED_PASSWORD"))
        self.assertEqual(rule_r2_success_after_failures(logs), [])


class TestR3(unittest.TestCase):
    def test_three_usernames_alerts(self):
        logs = [log(i * 60, "4.4.4.4", u, event="FAILED_INVALID_USER")
                for i, u in enumerate(["test", "guest", "oracle"])]
        alerts = rule_r3_multi_username(logs)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["attempt_count"], 3)
        self.assertEqual(alerts[0]["severity"], "MEDIUM")

    def test_same_username_repeated_does_not_alert(self):
        logs = [log(i * 10, "4.4.4.4", "root") for i in range(10)]
        self.assertEqual(rule_r3_multi_username(logs), [])


class TestSampleFile(unittest.TestCase):
    def test_expected_alerts_in_sample_log(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "logs", "sample_auth.log")
        entries, _ = parse_file(path, 2026)
        logs = [{"log_time": e["timestamp"], "ip_address": e["ip_address"],
                 "username": e["username"], "status": e["status"],
                 "event_type": e["event_type"]} for e in entries]
        alerts = detect(logs)
        found = sorted((a["rule_id"], a["ip_address"]) for a in alerts)
        self.assertEqual(found, sorted([
            ("R1", "203.0.113.45"), ("R1", "203.0.113.45"), ("R1", "185.220.101.4"),
            ("R2", "198.51.100.23"), ("R2", "203.0.113.77"),
            ("R3", "45.33.12.9"), ("R3", "185.220.101.4"),
        ]))


if __name__ == "__main__":
    unittest.main()
