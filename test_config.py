"""Tests for config.ini handling (detection thresholds) and the file hash helper."""

import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings  # noqa: E402
from detection.rules import rule_r1_brute_force, rule_r2_success_after_failures  # noqa: E402
from utils.helpers import file_sha256  # noqa: E402

T0 = datetime(2026, 10, 30, 10, 0, 0)


def log(seconds, ip, status="FAILED"):
    return {"log_time": T0 + timedelta(seconds=seconds), "ip_address": ip,
            "username": "root", "status": status,
            "event_type": "FAILED_PASSWORD" if status == "FAILED" else "ACCEPTED_PASSWORD"}


class TestDetectionConfig(unittest.TestCase):
    def setUp(self):
        # point the settings module at a temporary config.ini
        self.tmp = tempfile.mkdtemp()
        self.old_file = settings.CONFIG_FILE
        settings.CONFIG_FILE = os.path.join(self.tmp, "config.ini")

    def tearDown(self):
        settings.CONFIG_FILE = self.old_file

    def _write(self, text):
        with open(settings.CONFIG_FILE, "w", encoding="utf-8") as f:
            f.write(text)

    def test_defaults_match_proposal(self):
        cfg = settings.load_detection_config()          # no config.ini at all
        self.assertEqual(cfg["r1_failed_threshold"], 5)
        self.assertEqual(cfg["r1_window_minutes"], 5)
        self.assertEqual(cfg["r2_failed_threshold"], 3)
        self.assertEqual(cfg["r2_lookback_minutes"], 10)
        self.assertEqual(cfg["r3_username_threshold"], 3)
        self.assertEqual(cfg["r3_window_minutes"], 10)

    def test_values_come_from_config_file(self):
        self._write("[detection]\nr1_failed_threshold = 2\nr2_lookback_minutes = 20\n")
        cfg = settings.load_detection_config()
        self.assertEqual(cfg["r1_failed_threshold"], 2)
        self.assertEqual(cfg["r2_lookback_minutes"], 20)
        self.assertEqual(cfg["r3_window_minutes"], 10)      # untouched -> default

    def test_bad_values_fall_back_to_defaults(self):
        self._write("[detection]\nr1_failed_threshold = abc\nr1_window_minutes = -4\n")
        cfg = settings.load_detection_config()
        self.assertEqual(cfg["r1_failed_threshold"], 5)
        self.assertEqual(cfg["r1_window_minutes"], 5)

    def test_saving_db_settings_keeps_detection_section(self):
        self._write("[detection]\nr1_failed_threshold = 9\n")
        settings.save_config(dict(settings.DEFAULT_DB_CONFIG), "pw")
        self.assertEqual(settings.load_detection_config()["r1_failed_threshold"], 9)

    def test_rules_follow_config_values(self):
        self._write("[detection]\nr1_failed_threshold = 2\n")
        logs = [log(i * 10, "1.1.1.1") for i in range(3)]    # 3 failures > 2
        self.assertEqual(len(rule_r1_brute_force(logs)), 1)

    def test_r2_uses_ten_minute_lookback(self):
        # failures 11 minutes before the success -> too old (proposal: 10 minutes)
        old = [log(i, "3.3.3.3") for i in range(3)]
        old.append(log(11 * 60 + 5, "3.3.3.3", "SUCCESS"))
        self.assertEqual(rule_r2_success_after_failures(old), [])
        # failures 5 minutes before the success -> alert
        recent = [log(i, "3.3.3.3") for i in range(3)]
        recent.append(log(5 * 60, "3.3.3.3", "SUCCESS"))
        self.assertEqual(len(rule_r2_success_after_failures(recent)), 1)


class TestFileHash(unittest.TestCase):
    def test_same_content_same_hash_different_content_different_hash(self):
        paths = []
        for text in ("abc\n", "abc\n", "abd\n"):
            f = tempfile.NamedTemporaryFile("w", suffix=".log", delete=False)
            f.write(text)
            f.close()
            paths.append(f.name)
        try:
            h1, h2, h3 = (file_sha256(p) for p in paths)
            self.assertEqual(h1, h2)
            self.assertNotEqual(h1, h3)
            self.assertEqual(len(h1), 64)
        finally:
            for p in paths:
                os.remove(p)


if __name__ == "__main__":
    unittest.main()
