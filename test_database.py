"""
Integration test with a REAL MySQL server (uses a separate database called
mini_siem_test, so your real data is never touched).

If MySQL is not running / the password in config.ini is wrong, these tests are
skipped automatically instead of failing.

Run:  python -m unittest tests.test_database -v
"""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from config import settings  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "logs", "sample_auth.log")
TEST_DB = "mini_siem_test"


class TestDatabaseWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # use the credentials from the real config.ini, but a different database name
        cls.old_file = settings.CONFIG_FILE
        db, admin = settings.load_config()
        cls.tmp = tempfile.mkdtemp()
        settings.CONFIG_FILE = os.path.join(cls.tmp, "config.ini")
        db = dict(db, database=TEST_DB)
        settings.save_config(db, admin)

        from database import db as database
        cls.database = database
        ok, message = database.init_database()
        if not ok:
            settings.CONFIG_FILE = cls.old_file
            raise unittest.SkipTest(f"MySQL not available: {message}")
        for table in ("logs", "alerts", "import_history"):
            database.execute(f"DELETE FROM {table}")      # table names are fixed constants

    @classmethod
    def tearDownClass(cls):
        try:
            cls.database.execute(f"DROP DATABASE IF EXISTS `{TEST_DB}`")
        except Exception:                                  # noqa: BLE001
            pass
        settings.CONFIG_FILE = cls.old_file

    def setUp(self):
        # every test starts with empty tables
        for table in ("logs", "alerts", "import_history"):
            self.database.execute(f"DELETE FROM {table}")

    def test_live_watch_risk_score_and_report(self):
        from database import alert_repository
        from detection.risk import get_risk_table
        from utils.log_importer import import_lines
        from utils.log_watcher import LogWatcher
        from utils.report_generator import generate_report_html

        fd, path = tempfile.mkstemp(suffix=".log")
        os.close(fd)
        try:
            watcher = LogWatcher(path)                       # empty file, follow new lines

            def attack_lines(n, first_second=0):
                return "".join(
                    f"Nov  4 10:{(first_second + i) // 60:02d}:{(first_second + i) % 60:02d} srv "
                    f"sshd[9]: Failed password for root from 45.9.9.9 port {4000 + i} ssh2\n"
                    for i in range(n))

            # first 3 failures: not enough for R1 -> no alert yet
            with open(path, "a", encoding="utf-8") as f:
                f.write(attack_lines(3))
            r1 = import_lines(watcher.poll(), "live.log", 2026)
            self.assertEqual((r1["inserted"], r1["new_alerts"]), (3, 0))

            # 4 more failures arrive "live" -> 7 in a few seconds -> R1 fires
            with open(path, "a", encoding="utf-8") as f:
                f.write(attack_lines(4, first_second=3))
            r2 = import_lines(watcher.poll(), "live.log", 2026)
            self.assertEqual(r2["inserted"], 4)
            self.assertGreaterEqual(r2["new_alerts"], 1)
            self.assertGreaterEqual(alert_repository.count_alerts(), 1)

            # nothing new -> nothing happens
            self.assertEqual(watcher.poll(), [])

            # the attacker now has a risk score and shows up in the report
            risk = get_risk_table()
            self.assertEqual(risk[0]["ip_address"], "45.9.9.9")
            self.assertGreaterEqual(risk[0]["score"], 30)
            self.assertIn("45.9.9.9", generate_report_html())

            # a RESOLVED alert stops adding risk
            ids = [a["id"] for a in alert_repository.search_alerts()]
            alert_repository.update_status(ids, "RESOLVED")
            self.assertLess(get_risk_table()[0]["score"], risk[0]["score"])
        finally:
            os.remove(path)

    def test_import_duplicate_detection_archive(self):
        from database import alert_repository, import_repository, log_repository
        from detection.engine import run_detection
        from utils.log_importer import import_log_file

        first = import_log_file(SAMPLE, 2026)
        self.assertFalse(first["already_imported"])
        self.assertEqual(first["inserted"], first["parsed"])
        self.assertEqual(first["new_alerts"], 7)
        self.assertEqual(len(import_repository.list_imports()), 1)

        # same file again (even with another year) -> blocked by the file hash
        again = import_log_file(SAMPLE, 2025)
        self.assertTrue(again["already_imported"])
        self.assertEqual(log_repository.count_logs(), first["parsed"])

        # running detection again does not create duplicate alerts
        self.assertEqual(run_detection()["new"], 0)
        self.assertEqual(alert_repository.count_alerts(), 7)

        # archive -> hidden, restore -> visible again
        from datetime import datetime
        archived = log_repository.archive_logs_before(datetime(2026, 10, 29))
        self.assertGreater(archived, 0)
        self.assertEqual(log_repository.count_logs(archived=True), archived)
        log_repository.restore_all_logs()
        self.assertEqual(log_repository.count_logs(archived=True), 0)

        # export query returns every row, even if more than the table limit
        rows = log_repository.search_logs({}, limit=None)
        self.assertEqual(len(rows), first["parsed"])


if __name__ == "__main__":
    unittest.main()
