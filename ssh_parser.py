"""
Linux SSH authentication log parser.

Reads lines like:
    Oct 30 10:15:01 web01 sshd[1234]: Failed password for root from 203.0.113.5 port 52211 ssh2
    Oct 30 10:16:40 web01 sshd[1250]: Accepted password for alice from 192.168.1.20 port 50022 ssh2
    2026-10-30T10:15:01.123456+06:00 web01 sshd[1234]: Invalid user test from 198.51.100.7 port 4444

and turns each one into a dictionary with:
    timestamp, hostname, username, ip_address, event_type, status, severity,
    raw_log, raw_hash

Lines that are not SSH login events (session opened, disconnects, cron, ...)
are skipped and counted.
"""

import hashlib
import ipaddress
import os
import re
from datetime import datetime

# ---------------------------------------------------------------- line header
# Classic syslog format:  "Oct 30 10:15:01 hostname sshd[123]: message"
SYSLOG_HEADER = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# Newer ISO-8601 format: "2026-10-30T10:15:01.123+06:00 hostname sshd[123]: message"
ISO_HEADER = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+"
    r"(?P<host>\S+)\s+sshd(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

# ------------------------------------------------------------ message patterns
FAILED_RE = re.compile(
    r"^Failed (?:password|publickey|keyboard-interactive/pam) for "
    r"(?P<invalid>invalid user )?(?P<user>\S*) from (?P<ip>\S+) port \d+"
)
ACCEPTED_RE = re.compile(
    r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam) for "
    r"(?P<user>\S+) from (?P<ip>\S+) port \d+"
)
INVALID_USER_RE = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)")

MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], start=1)}


def _valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _classify(msg):
    """
    Decide what kind of SSH event the message is.
    Returns (event_type, status, severity, username, ip) or None.

    status   : SUCCESS / FAILED / INFO
    severity : INFO (normal), LOW (failed password), MEDIUM (unknown user)
    """
    m = FAILED_RE.match(msg)
    if m:
        if m.group("invalid"):
            return ("FAILED_INVALID_USER", "FAILED", "MEDIUM",
                    m.group("user") or "(empty)", m.group("ip"))
        return "FAILED_PASSWORD", "FAILED", "LOW", m.group("user"), m.group("ip")

    m = ACCEPTED_RE.match(msg)
    if m:
        event = "ACCEPTED_PUBLICKEY" if m.group("method") == "publickey" else "ACCEPTED_PASSWORD"
        return event, "SUCCESS", "INFO", m.group("user"), m.group("ip")

    # "Invalid user X from IP" is usually followed by a "Failed password for
    # invalid user X" line, so it is stored as INFO to avoid counting the
    # same failure twice.
    m = INVALID_USER_RE.match(msg)
    if m:
        return "INVALID_USER", "INFO", "MEDIUM", m.group("user") or "(empty)", m.group("ip")

    return None


def parse_line(line, year=None):
    """
    Parse one log line. Returns a dict, or None if the line is not an SSH
    login event we care about.
    """
    line = line.strip()
    if not line:
        return None

    m = SYSLOG_HEADER.match(line)
    if m:
        year = year or datetime.now().year
        try:
            timestamp = datetime.strptime(
                f"{year} {MONTHS[m.group('month')]} {m.group('day')} {m.group('time')}",
                "%Y %m %d %H:%M:%S")
        except (KeyError, ValueError):
            return None
    else:
        m = ISO_HEADER.match(line)
        if not m:
            return None
        timestamp = datetime.strptime(m.group("iso"), "%Y-%m-%dT%H:%M:%S")

    result = _classify(m.group("msg"))
    if result is None:
        return None
    event_type, status, severity, username, ip = result
    if not _valid_ip(ip):
        return None

    raw_hash = hashlib.sha256(f"{timestamp.isoformat()}|{line}".encode("utf-8")).hexdigest()
    return {
        "timestamp": timestamp,
        "hostname": m.group("host"),
        "username": username[:100],
        "ip_address": ip,
        "event_type": event_type,
        "status": status,
        "severity": severity,
        "raw_log": line,
        "raw_hash": raw_hash,
    }


def parse_file(file_path, year=None):
    """
    Parse a whole log file.

    `year` is used for classic syslog lines (they do not contain a year).
    If the month goes backwards (e.g. Dec -> Jan) the year is increased by one.

    Returns (entries, stats) where stats = {total, parsed, skipped}.
    """
    if not os.path.isfile(file_path):
        raise FileNotFoundError(f"File not found: {file_path}")

    year = year or datetime.now().year
    entries = []
    total = 0
    last_month = None

    with open(file_path, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            total += 1
            header = SYSLOG_HEADER.match(line.strip())
            if header and header.group("month") in MONTHS:
                month = MONTHS[header.group("month")]
                if last_month is not None and month < last_month - 6:
                    year += 1          # log rolled over into a new year
                last_month = month

            entry = parse_line(line, year)
            if entry:
                entries.append(entry)

    stats = {"total": total, "parsed": len(entries), "skipped": total - len(entries)}
    return entries, stats
