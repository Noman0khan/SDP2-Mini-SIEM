"""Tests for the live watcher (tail -f style reading) and import_lines parsing."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.log_watcher import LogWatcher  # noqa: E402

LINE1 = "Nov  4 10:15:03 srv sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2"
LINE2 = "Nov  4 10:15:05 srv sshd[1]: Failed password for admin from 1.2.3.4 port 23 ssh2"


class TestLogWatcher(unittest.TestCase):
    def setUp(self):
        fd, self.path = tempfile.mkstemp(suffix=".log")
        os.close(fd)

    def tearDown(self):
        os.remove(self.path)

    def _append(self, text):
        with open(self.path, "a", encoding="utf-8", newline="") as f:
            f.write(text)

    def test_only_new_lines_when_not_from_start(self):
        self._append("old line\n")
        w = LogWatcher(self.path)                 # starts at the end of the file
        self.assertEqual(w.poll(), [])
        self._append(LINE1 + "\n")
        self.assertEqual(w.poll(), [LINE1])
        self.assertEqual(w.poll(), [])            # nothing new -> nothing returned

    def test_from_start_reads_existing_lines(self):
        self._append("a\nb\n")
        self.assertEqual(LogWatcher(self.path, from_start=True).poll(), ["a", "b"])

    def test_half_written_line_waits_for_its_newline(self):
        w = LogWatcher(self.path)
        self._append(LINE1[:20])                  # writer is still in the middle of the line
        self.assertEqual(w.poll(), [])
        self._append(LINE1[20:] + "\n")
        self.assertEqual(w.poll(), [LINE1])

    def test_each_line_is_returned_only_once(self):
        w = LogWatcher(self.path)
        self._append(LINE1 + "\n" + LINE2 + "\n")
        self.assertEqual(w.poll(), [LINE1, LINE2])
        self._append(LINE1 + "\n")
        self.assertEqual(w.poll(), [LINE1])       # a new line, even if the text repeats

    def test_rotation_file_becomes_smaller(self):
        w = LogWatcher(self.path)
        self._append("x" * 200 + "\n")
        w.poll()
        with open(self.path, "w", encoding="utf-8") as f:    # file emptied / rotated
            f.write("fresh\n")
        self.assertEqual(w.poll(), ["fresh"])

    def test_windows_line_endings_and_blank_lines(self):
        w = LogWatcher(self.path)
        self._append("one\r\n\r\ntwo\r\n")
        self.assertEqual(w.poll(), ["one", "two"])

    def test_missing_file_raises_at_start(self):
        with self.assertRaises(FileNotFoundError):
            LogWatcher(self.path + ".missing")


class TestSimulator(unittest.TestCase):
    """The demo simulator must produce lines that our parser and rules understand."""

    def _rules_for(self, name):
        from datetime import datetime
        from detection.engine import detect
        from parser.ssh_parser import parse_line
        from tests.simulate_live_attack import scenario_lines
        now = datetime(2026, 11, 4, 10, 15, 0)
        entries = [parse_line(l, 2026) for l in scenario_lines(name, now)]
        self.assertTrue(all(entries), "every simulated line must be parsed")
        logs = [{"log_time": e["timestamp"], "username": e["username"],
                 "ip_address": e["ip_address"], "status": e["status"],
                 "event_type": e["event_type"]} for e in entries]
        return {a["rule_id"] for a in detect(logs)}

    def test_brute_scenario_triggers_r1(self):
        self.assertIn("R1", self._rules_for("brute"))

    def test_multi_scenario_triggers_r3(self):
        self.assertIn("R3", self._rules_for("multi"))

    def test_success_scenario_triggers_r2(self):
        self.assertIn("R2", self._rules_for("success"))


if __name__ == "__main__":
    unittest.main()
