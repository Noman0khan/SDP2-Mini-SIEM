"""Tests for the IP risk score and the HTML report (no database needed)."""

import os
import sys
import unittest
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config.settings import DEFAULT_RISK_CONFIG  # noqa: E402
from detection.risk import compute_ip_risk, level_for, overall_level  # noqa: E402
from utils.report_generator import build_report_html  # noqa: E402

CFG = dict(DEFAULT_RISK_CONFIG)


def act(ip, failed=0, success=0, usernames=1):
    return {"ip_address": ip, "failed": failed, "success": success,
            "usernames": usernames, "last_seen": datetime(2026, 10, 30, 10, 0, 0)}


def al(ip, high=0, medium=0, rules=""):
    return {"ip_address": ip, "high": high, "medium": medium,
            "alerts": high + medium, "rules": rules, "last_alert": None}


class TestRiskScore(unittest.TestCase):
    def test_formula_and_levels(self):
        # 1 HIGH (30) + 1 MEDIUM (15) + 30 failures (capped at 20) = 65 -> HIGH
        rows = compute_ip_risk([act("1.1.1.1", failed=30)], [al("1.1.1.1", 1, 1, "R1,R3")], CFG)
        self.assertEqual((rows[0]["score"], rows[0]["level"]), (65, "HIGH"))
        # two HIGH + one MEDIUM + failures = 95 -> CRITICAL
        rows = compute_ip_risk([act("2.2.2.2", failed=25)], [al("2.2.2.2", 2, 1, "R1,R2,R3")], CFG)
        self.assertEqual((rows[0]["score"], rows[0]["level"]), (95, "CRITICAL"))

    def test_score_never_above_100(self):
        rows = compute_ip_risk([act("3.3.3.3", failed=99)], [al("3.3.3.3", 5, 5)], CFG)
        self.assertEqual(rows[0]["score"], 100)

    def test_few_failures_without_alert_is_low(self):
        rows = compute_ip_risk([act("4.4.4.4", failed=2)], [], CFG)
        self.assertEqual((rows[0]["score"], rows[0]["level"]), (2, "LOW"))

    def test_ip_with_only_successes_is_left_out(self):
        self.assertEqual(compute_ip_risk([act("5.5.5.5", success=4)], [], CFG), [])

    def test_sorted_highest_score_first(self):
        rows = compute_ip_risk([act("a", failed=3), act("b", failed=10)],
                               [al("b", 1, 0, "R1")], CFG)
        self.assertEqual([r["ip_address"] for r in rows], ["b", "a"])

    def test_level_boundaries(self):
        self.assertEqual(level_for(19, CFG), "LOW")
        self.assertEqual(level_for(20, CFG), "MEDIUM")
        self.assertEqual(level_for(40, CFG), "HIGH")
        self.assertEqual(level_for(70, CFG), "CRITICAL")

    def test_r2_adds_account_review_advice(self):
        rows = compute_ip_risk([act("6.6.6.6", failed=5, success=1)],
                               [al("6.6.6.6", 1, 0, "R1,R2")], CFG)
        self.assertIn("review that account", rows[0]["advice"])

    def test_weights_can_be_changed(self):
        cfg = dict(CFG, high_alert_points=60)
        rows = compute_ip_risk([act("7.7.7.7", failed=0)], [al("7.7.7.7", 1, 0)], cfg)
        self.assertEqual(rows[0]["score"], 60)

    def test_overall_level(self):
        self.assertEqual(overall_level([]), "LOW")
        self.assertEqual(overall_level([{"level": "MEDIUM"}, {"level": "CRITICAL"}]), "CRITICAL")


class TestReport(unittest.TestCase):
    SUMMARY = {"total_logs": 93, "failed": 57, "success": 15,
               "suspicious_ips": 5, "high_alerts": 5, "medium_alerts": 2}

    def test_report_contains_data(self):
        rows = compute_ip_risk([act("9.9.9.9", failed=12)], [al("9.9.9.9", 1, 0, "R1")], CFG)
        html = build_report_html(self.SUMMARY, rows, [], datetime(2026, 11, 4, 12, 0, 0))
        self.assertIn("9.9.9.9", html)
        self.assertIn("Overall risk level", html)
        self.assertIn("93", html)
        self.assertIn("No alerts.", html)

    def test_malicious_text_is_escaped(self):
        evil = '<script>alert("x")</script>'
        alerts = [{"alert_time": datetime(2026, 11, 4), "rule_id": "R1", "ip_address": "1.1.1.1",
                   "severity": "HIGH", "attempt_count": 6, "reason": evil}]
        html = build_report_html(self.SUMMARY, [], alerts)
        self.assertNotIn("<script>alert", html)
        self.assertIn("&lt;script&gt;", html)


if __name__ == "__main__":
    unittest.main()
