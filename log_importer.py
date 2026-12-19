"""
Import workflow:  log file -> duplicate check -> parser -> MySQL -> detection.
"""

import os

from database import import_repository, log_repository
from detection.engine import run_detection
from parser.ssh_parser import parse_file, parse_line
from utils.helpers import file_sha256


def import_log_file(file_path, year=None):
    """
    Parse a log file, store the entries and run detection.

    If the very same file (same content) was imported before, nothing is
    stored and the result has already_imported=True.

    Returns a summary dict:
        total, parsed, skipped, inserted, duplicates, new_alerts,
        already_imported, previous (the earlier import_history row or None)
    """
    file_name = os.path.basename(file_path)
    file_hash = file_sha256(file_path)

    previous = import_repository.find_by_hash(file_hash)
    if previous:
        return {
            "total": previous["total_lines"], "parsed": previous["parsed_lines"],
            "skipped": 0, "inserted": 0, "duplicates": previous["parsed_lines"],
            "new_alerts": 0, "already_imported": True, "previous": previous,
        }

    entries, stats = parse_file(file_path, year)
    inserted = log_repository.insert_logs(entries, file_name)
    import_repository.add_import(file_name, file_hash, stats["total"], stats["parsed"])
    detection = run_detection()

    return {
        "total": stats["total"],
        "parsed": stats["parsed"],
        "skipped": stats["skipped"],
        "inserted": inserted,
        "duplicates": stats["parsed"] - inserted,
        "new_alerts": detection["new"],
        "already_imported": False,
        "previous": None,
    }


def import_lines(lines, source_name, year=None):
    """
    Live-watch version of the import: process a few new lines.

    Same parser, same duplicate protection (unique hash per line) and the same
    detection as a normal import, but without a file hash (the file keeps growing).
    Returns: {total, parsed, skipped, inserted, new_alerts}
    """
    entries = []
    for line in lines:
        entry = parse_line(line, year)
        if entry:
            entries.append(entry)

    inserted = log_repository.insert_logs(entries, source_name) if entries else 0
    new_alerts = run_detection()["new"] if inserted else 0
    return {
        "total": len(lines),
        "parsed": len(entries),
        "skipped": len(lines) - len(entries),
        "inserted": inserted,
        "new_alerts": new_alerts,
    }
