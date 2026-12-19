"""
Risk & Report tab: IP risk scores and the HTML security report.
"""

import os
import webbrowser
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from config.settings import BASE_DIR
from detection.risk import get_risk_table
from gui.widgets import DataTable, handle_db_errors
from utils.report_generator import save_report

COLUMNS = [
    ("ip_address", "IP Address", 125),
    ("score", "Risk Score", 80),
    ("level", "Level", 80),
    ("high_alerts", "HIGH Alerts", 85),
    ("medium_alerts", "MEDIUM Alerts", 100),
    ("failed", "Failed", 60),
    ("success", "Success", 65),
    ("usernames", "Usernames", 80),
    ("last_seen", "Last Seen", 140),
    ("advice", "Recommended Action", 520),
]


class RiskTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=15)
        self.app = app

        bar = ttk.Frame(self)
        bar.pack(fill="x")
        ttk.Button(bar, text="\U0001F4C4  Generate Report", style="Accent.TButton",
                   command=self.generate_report).pack(side="left")
        ttk.Button(bar, text="\u27F3  Refresh", command=self.refresh).pack(side="left", padx=6)
        ttk.Label(bar, text="Score = HIGH alerts x 30 + MEDIUM alerts x 15 + failed attempts "
                            "(max 20 points). Weights are stored in config.ini [risk].",
                  style="Muted.TLabel").pack(side="left", padx=10)

        self.table = DataTable(self, COLUMNS, height=18, selectmode="browse")
        self.table.pack(fill="both", expand=True, pady=(10, 0))
        self.table.tree.bind("<Double-1>", self._open_ip_logs)
        ttk.Label(self, text="Double-click an IP to see its logs. Resolved alerts no longer "
                             "add to the score.", style="Muted.TLabel").pack(anchor="w", pady=(6, 0))

    @handle_db_errors
    def refresh(self):
        self.table.load(get_risk_table(), tag_keys=("level",))

    def _open_ip_logs(self, _event=None):
        rows = self.table.selected_rows()
        if rows:
            self.app.show_logs_for_ip(rows[0]["ip_address"])

    @handle_db_errors
    def generate_report(self):
        path = filedialog.asksaveasfilename(
            title="Save security report", defaultextension=".html",
            initialdir=BASE_DIR,
            initialfile=f"mini_siem_report_{datetime.now():%Y%m%d_%H%M}.html",
            filetypes=[("HTML report", "*.html")])
        if not path:
            return
        save_report(path)
        self.app.set_status(f"Report saved: {os.path.basename(path)}")
        messagebox.showinfo("Report ready",
                            f"The report was saved to:\n{path}\n\n"
                            "It will open in your web browser now.\n"
                            "(Tip: Ctrl+P in the browser can save it as a PDF.)")
        webbrowser.open(Path(path).resolve().as_uri())
