"""
Alerts tab: view, filter, update status and export security alerts.
"""

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from database import alert_repository
from gui.widgets import DataTable, handle_db_errors, show_details
from utils.csv_exporter import export_rows
from utils.helpers import parse_date_input

COLUMNS = [
    ("id", "ID", 50),
    ("rule_id", "Rule", 45),
    ("rule_name", "Rule Name", 150),
    ("ip_address", "IP Address", 125),
    ("alert_time", "Timestamp", 145),
    ("attempt_count", "Attempts", 70),
    ("severity", "Severity", 75),
    ("status", "Status", 105),
    ("reason", "Reason", 420),
]

DETAIL_FIELDS = [
    ("id", "Alert ID"), ("rule_id", "Rule"), ("rule_name", "Rule Name"),
    ("ip_address", "IP Address"), ("alert_time", "Timestamp"),
    ("attempt_count", "Attempt Count"), ("severity", "Severity"),
    ("status", "Status"), ("created_at", "Detected At"), ("reason", "Reason"),
]


class AlertsTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=15)
        self.app = app
        self._last_filters = {}      # filters of the last search (used by CSV export)

        filters = ttk.LabelFrame(self, text="Filter Alerts", padding=10)
        filters.pack(fill="x")

        self.ip_var = tk.StringVar()
        self.severity_var = tk.StringVar()
        self.rule_var = tk.StringVar()
        self.status_var = tk.StringVar()
        self.from_var = tk.StringVar()
        self.to_var = tk.StringVar()

        def add(label, widget, row, col):
            ttk.Label(filters, text=label).grid(row=row, column=col, sticky="w", padx=(0, 4), pady=3)
            widget.grid(row=row, column=col + 1, sticky="w", padx=(0, 14), pady=3)

        add("IP Address", ttk.Entry(filters, textvariable=self.ip_var, width=18), 0, 0)
        add("Severity", ttk.Combobox(filters, textvariable=self.severity_var, width=10,
                                     state="readonly", values=["", "HIGH", "MEDIUM"]), 0, 2)
        add("Rule", ttk.Combobox(filters, textvariable=self.rule_var, width=6,
                                 state="readonly", values=["", "R1", "R2", "R3"]), 0, 4)
        add("Status", ttk.Combobox(filters, textvariable=self.status_var, width=14,
                                   state="readonly",
                                   values=[""] + alert_repository.ALERT_STATUSES), 0, 6)
        add("From", ttk.Entry(filters, textvariable=self.from_var, width=18), 1, 0)
        add("To", ttk.Entry(filters, textvariable=self.to_var, width=16), 1, 2)

        buttons = ttk.Frame(filters)
        buttons.grid(row=1, column=4, columnspan=4, sticky="w")
        ttk.Button(buttons, text="Search", style="Accent.TButton",
                   command=self.refresh).pack(side="left")
        ttk.Button(buttons, text="Reset", command=self.reset).pack(side="left", padx=6)

        # --- action buttons
        actions = ttk.Frame(self)
        actions.pack(fill="x", pady=(10, 4))
        ttk.Button(actions, text="Mark Acknowledged",
                   command=lambda: self.set_status("ACKNOWLEDGED")).pack(side="left")
        ttk.Button(actions, text="Mark Resolved",
                   command=lambda: self.set_status("RESOLVED")).pack(side="left", padx=6)
        ttk.Button(actions, text="View Logs of IP",
                   command=self.view_ip_logs).pack(side="left")
        ttk.Button(actions, text="Export CSV", command=self.export).pack(side="right")

        self.count_label = ttk.Label(self, style="Muted.TLabel")
        self.count_label.pack(anchor="w", pady=(4, 4))

        self.table = DataTable(self, COLUMNS, height=17)
        self.table.pack(fill="both", expand=True)
        self.table.tree.bind("<Double-1>", self._show_details)

        legend = ttk.Label(
            self, style="Muted.TLabel",
            text="R1 Brute Force (HIGH) · R2 Success after failures (HIGH) · "
                 "R3 Multiple usernames from one IP (MEDIUM)")
        legend.pack(anchor="w", pady=(6, 0))

    @handle_db_errors
    def refresh(self):
        try:
            date_from = parse_date_input(self.from_var.get())
            date_to = parse_date_input(self.to_var.get(), end_of_day=True)
        except ValueError as e:
            messagebox.showwarning("Invalid date", str(e))
            return
        filters = {
            "ip": self.ip_var.get().strip(),
            "severity": self.severity_var.get(),
            "rule_id": self.rule_var.get(),
            "status": self.status_var.get(),
            "date_from": date_from,
            "date_to": date_to,
        }
        rows = alert_repository.search_alerts(filters)
        self._last_filters = filters
        self.table.load(rows, tag_keys=("status", "severity"))
        self.count_label.config(text=f"{len(rows)} alert(s). Select rows to change status; "
                                     "double-click for details.")

    def reset(self):
        for var in (self.ip_var, self.severity_var, self.rule_var, self.status_var,
                    self.from_var, self.to_var):
            var.set("")
        self.refresh()

    @handle_db_errors
    def set_status(self, status):
        ids = self.table.selected_ids()
        if not ids:
            messagebox.showinfo("No selection", "Select one or more alerts first.")
            return
        changed = alert_repository.update_status(ids, status)
        self.app.refresh_all()
        self.app.set_status(f"{changed} alert(s) marked as {status}.")

    def view_ip_logs(self):
        rows = self.table.selected_rows()
        if not rows:
            messagebox.showinfo("No selection", "Select an alert first.")
            return
        self.app.show_logs_for_ip(rows[0]["ip_address"])

    def _show_details(self, _event):
        rows = self.table.selected_rows()
        if rows:
            show_details(self, "Alert Details", rows[0], DETAIL_FIELDS)

    @handle_db_errors
    def export(self):
        # Export EVERY alert that matches the current filters.
        rows = alert_repository.search_alerts(self._last_filters, limit=None)
        if not rows:
            messagebox.showinfo("Export", "There are no alerts to export.")
            return
        path = filedialog.asksaveasfilename(
            title="Export alerts", defaultextension=".csv", initialfile="security_alerts.csv",
            filetypes=[("CSV files", "*.csv")])
        if not path:
            return
        try:
            count = export_rows(path, rows, [c[0] for c in COLUMNS], [c[1] for c in COLUMNS])
            messagebox.showinfo("Export", f"{count} alert(s) exported to:\n{path}")
        except OSError as e:
            messagebox.showerror("Export failed", str(e))
