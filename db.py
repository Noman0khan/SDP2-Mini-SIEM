"""
Database connection helper.

All other modules call get_connection() instead of connecting to MySQL
themselves, so the connection settings live in exactly one place.
"""

import mysql.connector
from mysql.connector import Error

from config.settings import load_config

CREATE_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS logs (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    log_time     DATETIME     NOT NULL,
    hostname     VARCHAR(100),
    username     VARCHAR(100),
    ip_address   VARCHAR(45),
    event_type   VARCHAR(30)  NOT NULL,
    status       VARCHAR(10)  NOT NULL,
    severity     VARCHAR(10)  NOT NULL,
    raw_log      TEXT         NOT NULL,
    raw_hash     CHAR(64)     NOT NULL,
    source_file  VARCHAR(255),
    imported_at  DATETIME     DEFAULT CURRENT_TIMESTAMP,
    is_archived  TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uq_logs_hash (raw_hash),
    INDEX idx_logs_time (log_time),
    INDEX idx_logs_ip (ip_address),
    INDEX idx_logs_user (username),
    INDEX idx_logs_status (status)
)
"""

CREATE_ALERTS_TABLE = """
CREATE TABLE IF NOT EXISTS alerts (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    rule_id        VARCHAR(5)   NOT NULL,
    rule_name      VARCHAR(60)  NOT NULL,
    reason         VARCHAR(255) NOT NULL,
    ip_address     VARCHAR(45)  NOT NULL,
    alert_time     DATETIME     NOT NULL,
    attempt_count  INT          NOT NULL,
    severity       VARCHAR(10)  NOT NULL,
    status         VARCHAR(15)  NOT NULL DEFAULT 'NEW',
    created_at     DATETIME     DEFAULT CURRENT_TIMESTAMP,
    is_archived    TINYINT(1)   NOT NULL DEFAULT 0,
    UNIQUE KEY uq_alert (rule_id, ip_address, alert_time),
    INDEX idx_alerts_sev (severity)
)
"""

CREATE_IMPORT_HISTORY_TABLE = """
CREATE TABLE IF NOT EXISTS import_history (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    file_name    VARCHAR(255) NOT NULL,
    file_hash    CHAR(64)     NOT NULL,
    imported_at  DATETIME     DEFAULT CURRENT_TIMESTAMP,
    total_lines  INT          NOT NULL DEFAULT 0,
    parsed_lines INT          NOT NULL DEFAULT 0,
    UNIQUE KEY uq_import_file_hash (file_hash)
)
"""


def _settings():
    db, _ = load_config()
    return {
        "host": db["host"],
        "port": int(db["port"] or 3306),
        "user": db["user"],
        "password": db["password"],
    }, db["database"]


def get_connection():
    """Return a new connection to the Mini SIEM database."""
    params, database = _settings()
    return mysql.connector.connect(database=database, **params)


def init_database():
    """
    Create the database and tables if they do not exist.
    Returns (True, message) on success or (False, error message) on failure.
    """
    params, database = _settings()
    try:
        conn = mysql.connector.connect(**params)
        cur = conn.cursor()
        cur.execute(
            f"CREATE DATABASE IF NOT EXISTS `{database}` "
            "CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
        )
        cur.execute(f"USE `{database}`")
        cur.execute(CREATE_LOGS_TABLE)
        cur.execute(CREATE_ALERTS_TABLE)
        cur.execute(CREATE_IMPORT_HISTORY_TABLE)
        conn.commit()
        cur.close()
        conn.close()
        return True, "Database ready"
    except Error as e:
        return False, str(e)


def fetch_all(query, params=None):
    """Run a SELECT and return a list of dict rows."""
    conn = get_connection()
    try:
        cur = conn.cursor(dictionary=True)
        cur.execute(query, params or ())
        rows = cur.fetchall()
        cur.close()
        return rows
    finally:
        conn.close()


def fetch_value(query, params=None):
    """Run a SELECT that returns a single value (e.g. COUNT(*))."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(query, params or ())
        row = cur.fetchone()
        cur.close()
        return row[0] if row else None
    finally:
        conn.close()


def execute(query, params=None):
    """Run INSERT/UPDATE/DELETE and return the number of affected rows."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(query, params or ())
        conn.commit()
        count = cur.rowcount
        cur.close()
        return count
    finally:
        conn.close()


def execute_many(query, rows):
    """Run the same INSERT for many rows in one transaction."""
    if not rows:
        return 0
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.executemany(query, rows)
        conn.commit()
        count = cur.rowcount
        cur.close()
        return count
    finally:
        conn.close()
