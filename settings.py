"""
Application settings.

Database settings are stored in a small `config.ini` file that sits next to
main.py (or next to the .exe after packaging). If the file does not exist,
it is created automatically with default values.

Detection-rule thresholds live in the same config.ini file ([detection]
section), so they can be changed without touching the code - also after the
program has been packaged as an .exe.
"""

import configparser
import os
import sys

APP_NAME = "Mini SIEM"
APP_VERSION = "1.1.0"


def get_base_dir():
    """Folder of the running program (works for both .py and PyInstaller .exe)."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


BASE_DIR = get_base_dir()
CONFIG_FILE = os.path.join(BASE_DIR, "config.ini")

DEFAULT_DB_CONFIG = {
    "host": "localhost",
    "port": "3306",
    "user": "root",
    "password": "",
    "database": "mini_siem",
}

# Password required for administrative actions (archive / delete / restore).
DEFAULT_ADMIN_PASSWORD = "admin123"

# ---------------------------------------------------------------------------
# Detection rule thresholds (default values)
# ---------------------------------------------------------------------------
# These defaults are written to config.ini the first time the program runs.
# Edit config.ini (section [detection]) to change them - no code change needed.
#
# R1 - Brute force: MORE THAN r1_failed_threshold failed attempts from one IP
#      within r1_window_minutes   (5 -> alert on 6 or more failures)
# R2 - Suspicious success: successful login after at least r2_failed_threshold
#      failures from the same IP within the previous r2_lookback_minutes
# R3 - Multi-username: at least r3_username_threshold different usernames from
#      one IP within r3_window_minutes
DEFAULT_DETECTION_CONFIG = {
    "r1_failed_threshold": 5,
    "r1_window_minutes": 5,
    "r2_failed_threshold": 3,
    "r2_lookback_minutes": 10,
    "r3_username_threshold": 3,
    "r3_window_minutes": 10,
}

# ---------------------------------------------------------------------------
# Live watch (config.ini section [watch])
# ---------------------------------------------------------------------------
# interval_seconds : how often the watched log file is checked for new lines
DEFAULT_WATCH_CONFIG = {
    "interval_seconds": 2,
}

# ---------------------------------------------------------------------------
# IP risk score (config.ini section [risk])
# ---------------------------------------------------------------------------
# score = HIGH alerts x high_alert_points + MEDIUM alerts x medium_alert_points
#         + min(failed attempts x failed_attempt_points, failed_attempt_cap)
#         (the score never goes above 100)
# level : CRITICAL >= critical_score, HIGH >= high_score,
#         MEDIUM >= medium_score, otherwise LOW
DEFAULT_RISK_CONFIG = {
    "high_alert_points": 30,
    "medium_alert_points": 15,
    "failed_attempt_points": 1,
    "failed_attempt_cap": 20,
    "critical_score": 70,
    "high_score": 40,
    "medium_score": 20,
}

# Maximum rows shown in a table at once (keeps the GUI fast)
MAX_TABLE_ROWS = 2000


def _read_parser():
    """Return a ConfigParser filled from config.ini (empty if the file is missing)."""
    parser = configparser.ConfigParser()
    if os.path.exists(CONFIG_FILE):
        parser.read(CONFIG_FILE, encoding="utf-8")
    return parser


def load_config():
    """Read config.ini and return (db_config dict, admin_password)."""
    if not os.path.exists(CONFIG_FILE):
        save_config(DEFAULT_DB_CONFIG, DEFAULT_ADMIN_PASSWORD)
    parser = _read_parser()

    db = dict(DEFAULT_DB_CONFIG)
    if parser.has_section("database"):
        for key in db:
            db[key] = parser.get("database", key, fallback=db[key])

    admin_password = parser.get("admin", "password", fallback=DEFAULT_ADMIN_PASSWORD)
    return db, admin_password


def _load_int_section(section, defaults):
    """
    Read one config.ini section whose values are positive whole numbers.
    Missing or invalid values fall back to the defaults, so a damaged
    config.ini can never stop the program.
    """
    parser = _read_parser()
    cfg = dict(defaults)
    for key, default in defaults.items():
        try:
            value = int(parser.get(section, key, fallback=default))
        except ValueError:
            continue
        if value > 0:
            cfg[key] = value
    return cfg


def load_detection_config():
    """Detection thresholds ([detection] section) as a dict of ints."""
    return _load_int_section("detection", DEFAULT_DETECTION_CONFIG)


def load_watch_config():
    """Live watch settings ([watch] section) as a dict of ints."""
    return _load_int_section("watch", DEFAULT_WATCH_CONFIG)


def load_risk_config():
    """Risk score weights ([risk] section) as a dict of ints."""
    return _load_int_section("risk", DEFAULT_RISK_CONFIG)


def save_config(db_config, admin_password=None):
    """
    Write database / admin settings to config.ini.
    The [detection] section is kept (or created with defaults), so saving the
    database settings never erases the thresholds.
    """
    parser = _read_parser()
    if admin_password is None:
        admin_password = parser.get("admin", "password", fallback=DEFAULT_ADMIN_PASSWORD)
    parser["database"] = {k: str(v) for k, v in db_config.items()}
    parser["admin"] = {"password": admin_password}
    for section, defaults in (("detection", DEFAULT_DETECTION_CONFIG),
                              ("watch", DEFAULT_WATCH_CONFIG),
                              ("risk", DEFAULT_RISK_CONFIG)):
        if not parser.has_section(section):
            parser[section] = {k: str(v) for k, v in defaults.items()}
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        parser.write(f)
