"""
Administration tab — controlled management of records.

Rules that keep it "controlled":
  * the tab is locked until the admin password is entered;
  * records are first ARCHIVED (hidden, but kept);
  * only archived records can be permanently deleted, after confirmation;
  * archived records can be restored.
"""

import tkinter as tk
from tkinter import messagebox, ttk

from config.settings import load_config
from database import alert_repository, import_repository, log_repository
from gui.db_settings_dialog import DbSettingsDialog
from gui.widgets import DataTable, handle_db_errors
from utils.helpers import parse_date_input


class AdminTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=15)
        self.app = app
        self.unlocked = False

        # ------------------------------------------------ locked screen
        self.lock_frame = ttk.Frame(self)
        self.lock_frame.pack(expand=True)
        ttk.Label(self.lock_frame, text="Administrator Access",
                  style="Title.TLabel").pack(pady=(0, 6))
        ttk.Label(self.lock_frame, style="Muted.TLabel",
                  text="Archiving, restoring and deleting records requires the admin password."
                  ).pack(pady=(0, 12))
        self.password_var = tk.StringVar()
        entry = ttk.Entry(self.lock_frame, textvariable=self.password_var, show="*", width=28)
        entry.pack()
        entry.bind("<Return>", lambda e: self.unlock())
        ttk.Button(self.lock_frame, text="Unlock", style="Accent.TButton",
                   command=self.unlock).pack(pady=10)

        # ------------------------------------------------ admin screen
        self.admin_frame = ttk.Frame(self)

        top = ttk.Frame(self.admin_frame)
        top.pack(fill="x")
        self.summary_label = ttk.Label(top, style="Muted.TLabel")
        self.summary_label.pack(side="left")
        ttk.Button(top, text="Lock", command=self.lock).pack(side="right")
        ttk.Button(top, text="Database Settings",
                   command=self.open_db_settings).pack(side="right", padx=6)

        archive_box = ttk.LabelFrame(self.admin_frame, text="Archive Records", padding=10)
        archive_box.pack(fill="x", pady=(10, 0))
        ttk.Label(archive_box, text="Archive logs older than (YYYY-MM-DD):").grid(
            row=0, column=0, sticky="w")
        self.archive_date_var = tk.StringVar()
        ttk.Entry(archive_box, textvariable=self.archive_date_var, width=14).grid(
            row=0, column=1, padx=6)
        ttk.Button(archive_box, text="Archive Logs",
                   command=self.archive_old_logs).grid(row=0, column=2)
        ttk.Button(archive_box, text="Archive RESOLVED Alerts",
                   command=self.archive_resolved).grid(row=0, column=3, padx=(20, 0))

        # archived records in a sub-notebook
        notebook = ttk.Notebook(self.admin_frame)
        notebook.pack(fill="both", expand=True, pady=(12, 0))

        self.logs_table = self._archive_page(notebook, "Archived Logs", [
            ("id", "ID", 55), ("log_time", "Timestamp", 145),
            ("username", "Username", 110), ("ip_address", "IP Address", 125),
            ("event_type", "Event Type", 160), ("status", "Status", 75),
            ("raw_log", "Raw Log", 380),
        ], kind="logs")

        self.alerts_table = self._archive_page(notebook, "Archived Alerts", [
            ("id", "ID", 50), ("rule_id", "Rule", 45), ("ip_address", "IP Address", 125),
            ("alert_time", "Timestamp", 145), ("severity", "Severity", 75),
            ("status", "Status", 100), ("reason", "Reason", 380),
        ], kind="alerts")

        # read-only list of every imported file (from the import_history table)
        history_page = ttk.Frame(notebook, padding=8)
        notebook.add(history_page, text="Import History")
        self.history_table = DataTable(history_page, [
            ("id", "ID", 50), ("file_name", "File Name", 260),
            ("imported_at", "Imported At", 150), ("total_lines", "Lines", 70),
            ("parsed_lines", "Parsed", 70), ("file_hash", "SHA-256 Hash", 420),
        ], height=12, selectmode="browse")
        self.history_table.pack(fill="both", expand=True)

    # ---------------------------------------------------------------- layout
    def _archive_page(self, notebook, title, columns, kind):
        page = ttk.Frame(notebook, padding=8)
        notebook.add(page, text=title)
        buttons = ttk.Frame(page)
        buttons.pack(fill="x", pady=(0, 6))
        ttk.Button(buttons, text="Restore Selected",
                   command=lambda: self.restore(kind, selected=True)).pack(side="left")
        ttk.Button(buttons, text="Restore All",
                   command=lambda: self.restore(kind, selected=False)).pack(side="left", padx=6)
        ttk.Button(buttons, text="Delete All Archived Permanently", style="Danger.TButton",
                   command=lambda: self.delete_archived(kind)).pack(side="right")
        table = DataTable(page, columns, height=12)
        table.pack(fill="both", expand=True)
        return table

    # ---------------------------------------------------------------- lock
    def unlock(self):
        _, admin_password = load_config()
        if self.password_var.get() == admin_password:
            self.unlocked = True
            self.password_var.set("")
            self.lock_frame.pack_forget()
            self.admin_frame.pack(fill="both", expand=True)
            self.refresh()
        else:
            messagebox.showerror("Access denied", "Wrong admin password.")

    def lock(self):
        self.unlocked = False
        self.admin_frame.pack_forget()
        self.lock_frame.pack(expand=True)

    # ---------------------------------------------------------------- data
    @handle_db_errors
    def refresh(self):
        if not self.unlocked:
            return
        self.logs_table.load(log_repository.search_logs(archived=True), tag_keys=())
        self.alerts_table.load(alert_repository.search_alerts(archived=True), tag_keys=())
        self.history_table.load(import_repository.list_imports(), tag_keys=())
        self.summary_label.config(
            text=f"Active logs: {log_repository.count_logs()}   |   "
                 f"Archived logs: {log_repository.count_logs(archived=True)}   |   "
                 f"Active alerts: {alert_repository.count_alerts()}   |   "
                 f"Archived alerts: {alert_repository.count_alerts(archived=True)}")

    @handle_db_errors
    def archive_old_logs(self):
        try:
            date_value = parse_date_input(self.archive_date_var.get())
        except ValueError as e:
            messagebox.showwarning("Invalid date", str(e))
            return
        if date_value is None:
            messagebox.showwarning("Missing date", "Enter a date first, e.g. 2026-10-01.")
            return
        if not messagebox.askyesno("Confirm", f"Archive all logs older than {date_value:%Y-%m-%d}?"):
            return
        count = log_repository.archive_logs_before(date_value)
        self._done(f"{count} log(s) archived.")

    @handle_db_errors
    def archive_resolved(self):
        if not messagebox.askyesno("Confirm", "Archive all alerts with status RESOLVED?"):
            return
        count = alert_repository.archive_resolved_alerts()
        self._done(f"{count} alert(s) archived.")

    @handle_db_errors
    def restore(self, kind, selected):
        repo = log_repository if kind == "logs" else alert_repository
        table = self.logs_table if kind == "logs" else self.alerts_table
        if selected:
            ids = table.selected_ids()
            if not ids:
                messagebox.showinfo("No selection", "Select rows to restore.")
                return
            count = repo.set_archived_by_ids(ids, archived=False)
        else:
            if not messagebox.askyesno("Confirm", f"Restore ALL archived {kind}?"):
                return
            count = repo.restore_all_logs() if kind == "logs" else repo.restore_all_alerts()
        self._done(f"{count} {kind} restored.")

    @handle_db_errors
    def delete_archived(self, kind):
        if not messagebox.askyesno(
                "Permanent delete",
                f"This will PERMANENTLY delete all archived {kind}.\n"
                "Active records are not affected.\n\nContinue?", icon="warning"):
            return
        if kind == "logs":
            count = log_repository.delete_archived_logs()
        else:
            count = alert_repository.delete_archived_alerts()
        self._done(f"{count} archived {kind} deleted permanently.")

    def _done(self, message):
        self.app.refresh_all()
        self.app.set_status(message)
        messagebox.showinfo("Done", message)

    def open_db_settings(self):
        dialog = DbSettingsDialog(self)
        self.wait_window(dialog)
        if dialog.result:
            self.app.refresh_all()
