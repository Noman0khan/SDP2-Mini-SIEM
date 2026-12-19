"""
All SQL queries related to the `logs` table.
"""

from database.db import execute, execute_many, fetch_all, fetch_value
from config.settings import MAX_TABLE_ROWS

INSERT_LOG_SQL = """
INSERT IGNORE INTO logs
    (log_time, hostname, username, ip_address, event_type, status,
     severity, raw_log, raw_hash, source_file)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
"""


def insert_logs(parsed_logs, source_file):
    """
    Save parsed log entries. Lines already in the database (same raw_hash)
    are ignored, so importing the same file twice does not create duplicates.
    Returns the number of NEW rows inserted.
    """
    rows = [
        (
            log["timestamp"], log["hostname"], log["username"], log["ip_address"],
            log["event_type"], log["status"], log["severity"],
            log["raw_log"], log["raw_hash"], source_file,
        )
        for log in parsed_logs
    ]
    inserted = 0
    batch_size = 500
    for i in range(0, len(rows), batch_size):
        inserted += execute_many(INSERT_LOG_SQL, rows[i:i + batch_size])
    return inserted


def search_logs(filters=None, archived=False, limit=MAX_TABLE_ROWS):
    """
    Return log rows that match the given filters.

    filters keys (all optional): ip, username, date_from, date_to,
    status, severity, event_type

    limit: maximum rows (default MAX_TABLE_ROWS keeps the table fast);
           pass limit=None to get every matching row (used by CSV export).
    """
    filters = filters or {}
    sql = ("SELECT id, log_time, hostname, username, ip_address, event_type, "
           "status, severity, raw_log, source_file FROM logs WHERE is_archived = %s")
    params = [1 if archived else 0]

    if filters.get("ip"):
        sql += " AND ip_address LIKE %s"
        params.append(f"%{filters['ip']}%")
    if filters.get("username"):
        sql += " AND username LIKE %s"
        params.append(f"%{filters['username']}%")
    if filters.get("date_from"):
        sql += " AND log_time >= %s"
        params.append(filters["date_from"])
    if filters.get("date_to"):
        sql += " AND log_time <= %s"
        params.append(filters["date_to"])
    if filters.get("status"):
        sql += " AND status = %s"
        params.append(filters["status"])
    if filters.get("severity"):
        sql += " AND severity = %s"
        params.append(filters["severity"])
    if filters.get("event_type"):
        sql += " AND event_type = %s"
        params.append(filters["event_type"])

    sql += " ORDER BY log_time DESC, id DESC"
    if limit:
        sql += " LIMIT %s"
        params.append(int(limit))
    return fetch_all(sql, params)


def get_logs_for_detection():
    """Active (not archived) logs in time order — input for the detection engine."""
    return fetch_all(
        "SELECT id, log_time, username, ip_address, status, event_type "
        "FROM logs WHERE is_archived = 0 AND ip_address IS NOT NULL "
        "ORDER BY log_time, id"
    )


# ---------------------------------------------------------------- statistics
def count_logs(archived=False):
    return fetch_value("SELECT COUNT(*) FROM logs WHERE is_archived = %s",
                       (1 if archived else 0,))


def count_by_status(status):
    return fetch_value(
        "SELECT COUNT(*) FROM logs WHERE is_archived = 0 AND status = %s", (status,))


def top_failed_ips(limit=5):
    return fetch_all(
        "SELECT ip_address, COUNT(*) AS failures, "
        "COUNT(DISTINCT username) AS usernames, MAX(log_time) AS last_seen "
        "FROM logs WHERE is_archived = 0 AND status = 'FAILED' "
        "GROUP BY ip_address ORDER BY failures DESC LIMIT %s", (limit,))


def ip_activity():
    """
    One row per IP address (active logs only): how many failed / successful
    logins, how many different usernames were tried, first and last time seen.
    Used by the IP risk score.
    """
    rows = fetch_all(
        "SELECT ip_address, "
        "SUM(CASE WHEN status = 'FAILED'  THEN 1 ELSE 0 END) AS failed, "
        "SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) AS success, "
        "COUNT(DISTINCT username) AS usernames, "
        "MIN(log_time) AS first_seen, MAX(log_time) AS last_seen "
        "FROM logs WHERE is_archived = 0 AND ip_address IS NOT NULL "
        "GROUP BY ip_address")
    for r in rows:                       # SUM() returns Decimal -> plain int
        r["failed"] = int(r["failed"] or 0)
        r["success"] = int(r["success"] or 0)
    return rows


# ------------------------------------------------------------ administration
def archive_logs_before(date_value):
    """Archive all active logs older than the given date. Returns rows affected."""
    return execute(
        "UPDATE logs SET is_archived = 1 WHERE is_archived = 0 AND log_time < %s",
        (date_value,))


def set_archived_by_ids(ids, archived=True):
    """Archive (or restore) specific log rows by id."""
    if not ids:
        return 0
    placeholders = ", ".join(["%s"] * len(ids))
    return execute(
        f"UPDATE logs SET is_archived = %s WHERE id IN ({placeholders})",
        [1 if archived else 0, *ids])


def restore_all_logs():
    return execute("UPDATE logs SET is_archived = 0 WHERE is_archived = 1")


def delete_archived_logs():
    """Permanently delete ONLY archived logs (active logs are never deleted)."""
    return execute("DELETE FROM logs WHERE is_archived = 1")
