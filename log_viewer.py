"""
Log Viewer tab: search / filter parsed logs and export them as CSV.
"""

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from config.settings import MAX_TABLE_ROWS
from database import log_repository
from gui.widgets import DataTable, handle_db_errors, show_details
from utils.csv_exporter import export_rows
from utils.helpers import parse_date_input

COLUMNS = [
    ("id", "ID", 55),
    ("log_time", "Timestamp", 145),
    ("hostname", "Host", 90),
    ("username", "Username", 110),
    ("ip_address", "IP Address", 125),
    ("event_type", "Event Type", 160),
    ("status", "Status", 75),
    ("severity", "Severity", 75),
    ("raw_log", "Raw Log", 400),
]

DETAIL_FIELDS = [
    ("id", "ID"), ("log_time", "Timestamp"), ("hostname", "Host"),
    ("username", "Username"), ("ip_address", "IP Address"),
    ("event_type", "Event Type"), ("status", "Status"), ("severity", "Severity"),
    ("source_file", "Source File"), ("raw_log", "Raw Log"),
]

EVENT_TYPES = ["", "FAILED_PASSWORD", "FAILED_INVALID_USER", "INVALID_USER",
               "ACCEPTED_PASSWORD", "ACCEPTED_PUBLICKEY"]


class LogViewerTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=15)
        self.app = app
        self._last_filters = {}      # filters of the last search (used by CSV export)

        filters = ttk.LabelFrame(self, text="Search & Filter", padding=10)
        filters.pack(fill="x")

        self.ip_var = tk.StringVar()
        self.user_var = tk.StringVar()
        self.status_var = tk.StringVar()
        self.severity_var = tk.StringVar()
        self.from_var = tk.StringVar()
        self.to_var = tk.StringVar()
        self.event_var = tk.StringVar()

        def add(label, widget, row, col):
            ttk.Label(filters, text=label).grid(row=row, column=col, sticky="w", padx=(0, 4), pady=3)
            widget.grid(row=row, column=col + 1, sticky="w", padx=(0, 14), pady=3)

        add("IP Address", ttk.Entry(filters, textvariable=self.ip_var, width=18), 0, 0)
        add("Username", ttk.Entry(filters, textvariable=self.user_var, width=16), 0, 2)
        add("Status", ttk.Combobox(filters, textvariable=self.status_var, width=10,
                                   state="readonly", values=["", "SUCCESS", "FAILED", "INFO"]), 0, 4)
        add("Severity", ttk.Combobox(filters, textvariable=self.severity_var, width=10,
                                     state="readonly", values=["", "INFO", "LOW", "MEDIUM"]), 0, 6)
        add("From", ttk.Entry(filters, textvariable=self.from_var, width=18), 1, 0)
        add("To", ttk.Entry(filters, textvariable=self.to_var, width=16), 1, 2)
        add("Event", ttk.Combobox(filters, textvariable=self.event_var, width=22,
                                  state="readonly", values=EVENT_TYPES), 1, 4)

        buttons = ttk.Frame(filters)
        buttons.grid(row=1, column=6, columnspan=3, sticky="w")
        ttk.Button(buttons, text="Search", style="Accent.TButton",
                   command=self.refresh).pack(side="left")
        ttk.Button(buttons, text="Reset", command=self.reset).pack(side="left", padx=6)
        ttk.Button(buttons, text="Export CSV", command=self.export).pack(side="left")

        ttk.Label(filters, text="Date format: YYYY-MM-DD or YYYY-MM-DD HH:MM",
                  style="Muted.TLabel").grid(row=2, column=0, columnspan=6, sticky="w")

        self.count_label = ttk.Label(self, style="Muted.TLabel")
        self.count_label.pack(anchor="w", pady=(8, 4))

        self.table = DataTable(self, COLUMNS, height=18)
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<Double-1>", self._show_details)
        filters.bind_all("<Return>", self._on_enter)

    def _on_enter(self, event):
        # Pressing Enter inside a filter box runs the search
        if str(event.widget).startswith(str(self)):
            self.refresh()

    def _collect_filters(self):
        try:
            date_from = parse_date_input(self.from_var.get())
            date_to = parse_date_input(self.to_var.get(), end_of_day=True)
        except ValueError as e:
            messagebox.showwarning("Invalid date", str(e))
            return None
        return {
            "ip": self.ip_var.get().strip(),
            "username": self.user_var.get().strip(),
            "status": self.status_var.get(),
            "severity": self.severity_var.get(),
            "event_type": self.event_var.get(),
            "date_from": date_from,
            "date_to": date_to,
        }

    @handle_db_errors
    def refresh(self):
        filters = self._collect_filters()
        if filters is None:
            return
        rows = log_repository.search_logs(filters)
        self._last_filters = filters
        self.table.load(rows, tag_keys=("severity", "status"))
        note = f" (showing first {MAX_TABLE_ROWS})" if len(rows) >= MAX_TABLE_ROWS else ""
        self.count_label.config(text=f"{len(rows)} log record(s) found{note}. "
                                     "Double-click a row to see the full log line.")

    def reset(self):
        for var in (self.ip_var, self.user_var, self.status_var, self.severity_var,
                    self.from_var, self.to_var, self.event_var):
            var.set("")
        self.refresh()

    def filter_by_ip(self, ip):
        self.reset()
        self.ip_var.set(ip)
        self.refresh()

    def _show_details(self, _event):
        rows = self.table.selected_rows()
        if rows:
            show_details(self, "Log Details", rows[0], DETAIL_FIELDS)

    @handle_db_errors
    def export(self):
        # Export EVERY row that matches the current filters (not only the
        # first MAX_TABLE_ROWS rows that are shown in the table).
        rows = log_repository.search_logs(self._last_filters, limit=None)
        if not rows:
            messagebox.showinfo("Export", "There are no rows to export.")
            return
        path = filedialog.asksaveasfilename(
            title="Export logs", defaultextension=".csv", initialfile="ssh_logs.csv",
            filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        keys = [c[0] for c in COLUMNS] + ["source_file"]
        titles = [c[1] for c in COLUMNS] + ["Source File"]
        try:
            count = export_rows(path, rows, keys, titles)
            messagebox.showinfo("Export", f"{count} row(s) exported to:\n{path}")
        except OSError as e:
            messagebox.showerror("Export failed", str(e))
