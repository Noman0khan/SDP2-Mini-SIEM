"""
All SQL queries related to the `alerts` table.
"""

from database.db import execute, execute_many, fetch_all, fetch_value
from config.settings import MAX_TABLE_ROWS

INSERT_ALERT_SQL = """
INSERT IGNORE INTO alerts
    (rule_id, rule_name, reason, ip_address, alert_time, attempt_count, severity)
VALUES (%s, %s, %s, %s, %s, %s, %s)
"""

ALERT_STATUSES = ["NEW", "ACKNOWLEDGED", "RESOLVED"]


def insert_alerts(alerts):
    """
    Save alerts produced by the detection engine.
    The UNIQUE key (rule_id, ip_address, alert_time) stops the same alert
    being stored twice when detection is run again.
    Returns the number of NEW alerts inserted.
    """
    rows = [
        (a["rule_id"], a["rule_name"], a["reason"], a["ip_address"],
         a["alert_time"], a["attempt_count"], a["severity"])
        for a in alerts
    ]
    return execute_many(INSERT_ALERT_SQL, rows)


def search_alerts(filters=None, archived=False, limit=MAX_TABLE_ROWS):
    """
    filters keys (optional): ip, severity, rule_id, status, date_from, date_to
    limit: maximum rows (None = every matching row, used by CSV export).
    """
    filters = filters or {}
    sql = ("SELECT id, rule_id, rule_name, reason, ip_address, alert_time, "
           "attempt_count, severity, status, created_at "
           "FROM alerts WHERE is_archived = %s")
    params = [1 if archived else 0]

    if filters.get("ip"):
        sql += " AND ip_address LIKE %s"
        params.append(f"%{filters['ip']}%")
    if filters.get("severity"):
        sql += " AND severity = %s"
        params.append(filters["severity"])
    if filters.get("rule_id"):
        sql += " AND rule_id = %s"
        params.append(filters["rule_id"])
    if filters.get("status"):
        sql += " AND status = %s"
        params.append(filters["status"])
    if filters.get("date_from"):
        sql += " AND alert_time >= %s"
        params.append(filters["date_from"])
    if filters.get("date_to"):
        sql += " AND alert_time <= %s"
        params.append(filters["date_to"])

    sql += " ORDER BY alert_time DESC, id DESC"
    if limit:
        sql += " LIMIT %s"
        params.append(int(limit))
    return fetch_all(sql, params)


def recent_alerts(limit=10):
    return search_alerts()[:limit]


def update_status(ids, status):
    if not ids or status not in ALERT_STATUSES:
        return 0
    placeholders = ", ".join(["%s"] * len(ids))
    return execute(f"UPDATE alerts SET status = %s WHERE id IN ({placeholders})",
                   [status, *ids])


# ---------------------------------------------------------------- statistics
def count_alerts(archived=False):
    return fetch_value("SELECT COUNT(*) FROM alerts WHERE is_archived = %s",
                       (1 if archived else 0,))


def count_suspicious_ips():
    """Number of different IPs that have at least one active alert."""
    return fetch_value(
        "SELECT COUNT(DISTINCT ip_address) FROM alerts WHERE is_archived = 0")


def count_by_severity():
    rows = fetch_all(
        "SELECT severity, COUNT(*) AS total FROM alerts "
        "WHERE is_archived = 0 GROUP BY severity")
    return {r["severity"]: r["total"] for r in rows}


def alert_counts_by_ip():
    """
    One row per IP that has active alerts which are not RESOLVED yet:
    number of HIGH / MEDIUM alerts, which rules fired, time of the latest alert.
    Used by the IP risk score (a resolved alert no longer adds risk).
    """
    rows = fetch_all(
        "SELECT ip_address, "
        "SUM(CASE WHEN severity = 'HIGH'   THEN 1 ELSE 0 END) AS high, "
        "SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium, "
        "COUNT(*) AS alerts, "
        "GROUP_CONCAT(DISTINCT rule_id ORDER BY rule_id SEPARATOR ',') AS rules, "
        "MAX(alert_time) AS last_alert "
        "FROM alerts WHERE is_archived = 0 AND status <> 'RESOLVED' "
        "GROUP BY ip_address")
    for r in rows:
        r["high"] = int(r["high"] or 0)
        r["medium"] = int(r["medium"] or 0)
    return rows


# ------------------------------------------------------------ administration
def set_archived_by_ids(ids, archived=True):
    if not ids:
        return 0
    placeholders = ", ".join(["%s"] * len(ids))
    return execute(f"UPDATE alerts SET is_archived = %s WHERE id IN ({placeholders})",
                   [1 if archived else 0, *ids])


def archive_resolved_alerts():
    return execute(
        "UPDATE alerts SET is_archived = 1 WHERE is_archived = 0 AND status = 'RESOLVED'")


def restore_all_alerts():
    return execute("UPDATE alerts SET is_archived = 0 WHERE is_archived = 1")


def delete_archived_alerts():
    """Permanently delete ONLY archived alerts."""
    return execute("DELETE FROM alerts WHERE is_archived = 1")
