"""
All SQL queries related to the `import_history` table.

One row is stored for every successfully imported log file. The SHA-256 hash of
the file content is UNIQUE, so the same file cannot be imported twice.
"""

from database.db import execute, fetch_all


def find_by_hash(file_hash):
    """Return the earlier import of a file with this hash, or None."""
    rows = fetch_all(
        "SELECT id, file_name, file_hash, imported_at, total_lines, parsed_lines "
        "FROM import_history WHERE file_hash = %s", (file_hash,))
    return rows[0] if rows else None


def add_import(file_name, file_hash, total_lines, parsed_lines):
    """Remember an imported file. Returns the number of rows stored (1 or 0)."""
    return execute(
        "INSERT IGNORE INTO import_history "
        "(file_name, file_hash, total_lines, parsed_lines) VALUES (%s, %s, %s, %s)",
        (file_name, file_hash, total_lines, parsed_lines))


def list_imports():
    """All imports, newest first."""
    return fetch_all(
        "SELECT id, file_name, file_hash, imported_at, total_lines, parsed_lines "
        "FROM import_history ORDER BY imported_at DESC, id DESC")
