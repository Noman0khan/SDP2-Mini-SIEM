"""CSV export for logs and alerts."""

import csv

from utils.helpers import format_value


def export_rows(file_path, rows, columns, headers=None):
    """
    Write a list of dict rows to a CSV file.

    columns : keys to take from each row (in order)
    headers : column titles for the first line (defaults to `columns`)
    Returns the number of data rows written.
    """
    headers = headers or columns
    # utf-8-sig lets Microsoft Excel open the file with correct characters
    with open(file_path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.writer(f)
        writer.writerow(headers)
        for row in rows:
            writer.writerow([format_value(row.get(col)) for col in columns])
    return len(rows)
