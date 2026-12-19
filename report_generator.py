"""
Security report: one self-contained HTML file (opens in any browser, can be
printed to PDF with Ctrl+P).

The report shows a summary, the overall risk level, the riskiest IP addresses
with the recommended action and the latest alerts. All values that come from
log files are HTML-escaped, so a malicious username inside a log line can never
inject anything into the report.
"""

from datetime import datetime
from html import escape

from database import alert_repository, log_repository
from detection.risk import get_risk_table, overall_level

LEVEL_COLORS = {"CRITICAL": "#b91c1c", "HIGH": "#ea580c", "MEDIUM": "#ca8a04", "LOW": "#16a34a"}


def _fmt(value):
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return "" if value is None else str(value)


def _badge(level):
    color = LEVEL_COLORS.get(level, "#6b7280")
    return f'<span class="badge" style="background:{color}">{escape(level)}</span>'


def build_report_html(summary, risk_rows, alerts, generated_at=None, top_n=10):
    """Create the HTML text from plain data (no database access here)."""
    generated_at = generated_at or datetime.now()
    overall = overall_level(risk_rows)

    cards = "".join(
        f'<div class="card"><div class="num">{escape(str(value))}</div>'
        f'<div class="lbl">{escape(label)}</div></div>'
        for label, value in (
            ("Total logs", summary["total_logs"]),
            ("Failed logins", summary["failed"]),
            ("Successful logins", summary["success"]),
            ("Suspicious IPs", summary["suspicious_ips"]),
            ("HIGH alerts", summary["high_alerts"]),
            ("MEDIUM alerts", summary["medium_alerts"]),
        ))

    ip_rows = "".join(
        "<tr>"
        f"<td>{escape(r['ip_address'])}</td><td>{r['score']}</td><td>{_badge(r['level'])}</td>"
        f"<td>{r['failed']}</td><td>{r['success']}</td><td>{r['usernames']}</td>"
        f"<td>{escape(r['rules'])}</td><td>{escape(_fmt(r['last_seen']))}</td>"
        f"<td>{escape(r['advice'])}</td></tr>"
        for r in risk_rows[:top_n]
    ) or '<tr><td colspan="9">No suspicious IP address found.</td></tr>'

    alert_rows = "".join(
        "<tr>"
        f"<td>{escape(_fmt(a['alert_time']))}</td><td>{escape(str(a['rule_id']))}</td>"
        f"<td>{escape(a['ip_address'])}</td><td>{_badge(a['severity'])}</td>"
        f"<td>{a['attempt_count']}</td><td>{escape(a['reason'])}</td></tr>"
        for a in alerts
    ) or '<tr><td colspan="6">No alerts.</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Mini SIEM Security Report</title>
<style>
 body {{ font-family: Segoe UI, Arial, sans-serif; margin: 32px auto; max-width: 1100px; color: #1f2937; }}
 h1 {{ margin-bottom: 4px; }} h2 {{ margin-top: 32px; border-bottom: 2px solid #e5e7eb; padding-bottom: 4px; }}
 .muted {{ color: #6b7280; }}
 .cards {{ display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; }}
 .card {{ flex: 1 1 150px; background: #f3f4f6; border-radius: 8px; padding: 12px 16px; }}
 .num {{ font-size: 26px; font-weight: 700; }} .lbl {{ color: #6b7280; font-size: 13px; }}
 table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
 th, td {{ border: 1px solid #d1d5db; padding: 6px 8px; text-align: left; vertical-align: top; }}
 th {{ background: #e5e7eb; }}
 .badge {{ color: #fff; padding: 2px 8px; border-radius: 10px; font-size: 12px; font-weight: 600; }}
 .overall {{ font-size: 18px; margin: 12px 0; }}
</style></head><body>
<h1>Mini SIEM - Security Report</h1>
<div class="muted">Generated: {escape(_fmt(generated_at))}</div>

<h2>Summary</h2>
<div class="overall">Overall risk level: {_badge(overall)}</div>
<div class="cards">{cards}</div>

<h2>Riskiest IP addresses</h2>
<table><tr><th>IP address</th><th>Score</th><th>Level</th><th>Failed</th><th>Success</th>
<th>Usernames tried</th><th>Rules</th><th>Last seen</th><th>Recommended action</th></tr>
{ip_rows}</table>

<h2>Latest alerts</h2>
<table><tr><th>Time</th><th>Rule</th><th>IP address</th><th>Severity</th><th>Attempts</th><th>Reason</th></tr>
{alert_rows}</table>

<p class="muted" style="margin-top:32px">The risk score is calculated from simple, adjustable rules
(see config.ini, section [risk]). It is a decision aid for the administrator, not a final verdict.</p>
</body></html>
"""


def generate_report_html(alert_limit=20):
    """Collect the data from MySQL and build the report text."""
    severity = alert_repository.count_by_severity()
    summary = {
        "total_logs": log_repository.count_logs(),
        "failed": log_repository.count_by_status("FAILED"),
        "success": log_repository.count_by_status("SUCCESS"),
        "suspicious_ips": alert_repository.count_suspicious_ips(),
        "high_alerts": severity.get("HIGH", 0),
        "medium_alerts": severity.get("MEDIUM", 0),
    }
    return build_report_html(
        summary, get_risk_table(),
        alert_repository.search_alerts(limit=alert_limit))


def save_report(file_path):
    """Write the report to a file. Returns the file path."""
    with open(file_path, "w", encoding="utf-8") as f:
        f.write(generate_report_html())
    return file_path
