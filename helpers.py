"""Small helper functions shared by the GUI modules."""

import hashlib
from datetime import datetime

DATE_FORMATS = ["%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"]


def parse_date_input(text, end_of_day=False):
    """
    Convert user text like '2026-10-30' or '2026-10-30 14:05' to a datetime.
    Returns None for empty text. Raises ValueError for invalid text.
    If only a date is given and end_of_day=True, the time becomes 23:59:59.
    """
    text = (text or "").strip()
    if not text:
        return None
    for fmt in DATE_FORMATS:
        try:
            value = datetime.strptime(text, fmt)
            if fmt == "%Y-%m-%d" and end_of_day:
                value = value.replace(hour=23, minute=59, second=59)
            return value
        except ValueError:
            continue
    raise ValueError(f"Invalid date: '{text}'. Use YYYY-MM-DD or YYYY-MM-DD HH:MM")


def format_value(value):
    """Make database values look nice inside a Treeview."""
    if value is None:
        return ""
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d %H:%M:%S")
    return str(value)


def file_sha256(file_path):
    """SHA-256 hash of a whole file (read in small blocks, so big files are fine)."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()
