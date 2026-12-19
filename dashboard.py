"""
Dashboard tab: summary cards, top attacking IPs and recent alerts.
"""

import tkinter as tk
from tkinter import ttk

from database import alert_repository, log_repository
from gui.widgets import COLORS, DataTable, handle_db_errors


class StatCard(tk.Frame):
    """Coloured box with a big number and a caption."""

    def __init__(self, parent, title, color):
        super().__init__(parent, bg=color, padx=18, pady=14)
        self.value_label = tk.Label(self, text="0", bg=color, fg="white",
                                    font=("Segoe UI", 24, "bold"))
        self.value_label.pack(anchor="w")
        tk.Label(self, text=title, bg=color, fg="white",
                 font=("Segoe UI", 10)).pack(anchor="w")

    def set(self, value):
        self.value_label.config(text=f"{value or 0:,}")


class DashboardTab(ttk.Frame):
    def __init__(self, parent, app):
        super().__init__(parent, padding=15)
        self.app = app

        # --- summary cards
        cards = ttk.Frame(self)
        cards.pack(fill="x")
        self.cards = {
            "total": StatCard(cards, "Total Logs", COLORS["card_blue"]),
            "failed": StatCard(cards, "Failed Logins", COLORS["card_orange"]),
            "success": StatCard(cards, "Successful Logins", COLORS["card_green"]),
            "ips": StatCard(cards, "Suspicious IPs", COLORS["card_purple"]),
            "alerts": StatCard(cards, "Total Alerts", COLORS["card_red"]),
        }
        for i, card in enumerate(self.cards.values()):
            card.grid(row=0, column=i, sticky="nsew", padx=(0 if i == 0 else 10, 0))
            cards.columnconfigure(i, weight=1)

        self.severity_label = ttk.Label(self, style="Muted.TLabel")
        self.severity_label.pack(anchor="w", pady=(10, 0))

        # --- two tables side by side
        bottom = ttk.Frame(self)
        bottom.pack(fill="both", expand=True, pady=(10, 0))
        bottom.columnconfigure(0, weight=2)
        bottom.columnconfigure(1, weight=3)
        bottom.rowconfigure(0, weight=1)

        left = ttk.LabelFrame(bottom, text="Top Attacking IPs (failed logins)", padding=8)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        self.top_ips = DataTable(left, [
            ("ip_address", "IP Address", 130),
            ("failures", "Failures", 70),
            ("usernames", "Usernames", 80),
            ("last_seen", "Last Seen", 140),
        ], height=10, selectmode="browse")
        self.top_ips.pack(fill="both", expand=True)
        self.top_ips.tree.bind("<Double-1>", self._open_ip_logs)
        ttk.Label(left, text="Double-click an IP to see its logs",
                  style="Muted.TLabel").pack(anchor="w", pady=(4, 0))

        right = ttk.LabelFrame(bottom, text="Recent Alerts", padding=8)
        right.grid(row=0, column=1, sticky="nsew")
        self.recent = DataTable(right, [
            ("rule_id", "Rule", 45),
            ("ip_address", "IP Address", 120),
            ("alert_time", "Time", 140),
            ("attempt_count", "Count", 55),
            ("severity", "Severity", 70),
            ("reason", "Reason", 260),
        ], height=10, selectmode="browse")
        self.recent.pack(fill="both", expand=True)

    @handle_db_errors
    def refresh(self):
        self.cards["total"].set(log_repository.count_logs())
        self.cards["failed"].set(log_repository.count_by_status("FAILED"))
        self.cards["success"].set(log_repository.count_by_status("SUCCESS"))
        self.cards["ips"].set(alert_repository.count_suspicious_ips())
        self.cards["alerts"].set(alert_repository.count_alerts())

        sev = alert_repository.count_by_severity()
        self.severity_label.config(
            text=f"Alert severity —  HIGH: {sev.get('HIGH', 0)}    "
                 f"MEDIUM: {sev.get('MEDIUM', 0)}")

        self.top_ips.load(log_repository.top_failed_ips(10), tag_keys=())
        self.recent.load(alert_repository.recent_alerts(15))

    def _open_ip_logs(self, _event):
        rows = self.top_ips.selected_rows()
        if rows:
            self.app.show_logs_for_ip(rows[0]["ip_address"])
