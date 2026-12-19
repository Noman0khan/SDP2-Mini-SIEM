"""
Main application window: header, toolbar, tabs and status bar.
"""

import os
import secrets
import tkinter as tk
from datetime import datetime, timedelta
from tkinter import filedialog, messagebox, ttk

from config.settings import APP_NAME, APP_VERSION, BASE_DIR, load_watch_config
from detection.engine import run_detection
from gui.admin_view import AdminTab
from gui.alerts_view import AlertsTab
from gui.dashboard import DashboardTab
from gui.log_viewer import LogViewerTab
from gui.risk_view import RiskTab
from gui.widgets import COLORS, handle_db_errors, setup_styles
from utils.log_importer import import_lines, import_log_file
from utils.log_watcher import LogWatcher


class MiniSiemApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} — SSH Log Analyzer & Threat Detection")
        self.geometry("1280x760")
        self.minsize(1050, 620)
        setup_styles(self)

        self.watcher = None          # LogWatcher while live watch is running
        self._watch_job = None       # id of the pending Tk timer
        self._watch_name = ""
        self._watch_path = ""
        self._watch_year = datetime.now().year
        self._demo_job = None       # scheduled write of the next simulated SSH event
        self._demo_lines = []       # fresh log lines for the current demo run
        self._demo_index = 0
        self._watch_totals = {"logs": 0, "alerts": 0}
        self.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_header()
        self._build_toolbar()

        self.notebook = ttk.Notebook(self)
        self.notebook.pack(fill="both", expand=True, padx=10)
        self.dashboard = DashboardTab(self.notebook, self)
        self.log_viewer = LogViewerTab(self.notebook, self)
        self.alerts = AlertsTab(self.notebook, self)
        self.risk = RiskTab(self.notebook, self)
        self.admin = AdminTab(self.notebook, self)
        self.notebook.add(self.dashboard, text="Dashboard")
        self.notebook.add(self.log_viewer, text="Log Viewer")
        self.notebook.add(self.alerts, text="Alerts")
        self.notebook.add(self.risk, text="Risk & Report")
        self.notebook.add(self.admin, text="Administration")

        self.status_var = tk.StringVar(value="Ready")
        status = tk.Label(self, textvariable=self.status_var, anchor="w",
                          bg="#e5e7eb", fg=COLORS["text"], padx=10, pady=4)
        status.pack(fill="x", side="bottom")

    # ---------------------------------------------------------------- layout
    def _build_header(self):
        header = tk.Frame(self, bg=COLORS["header"], height=56)
        header.pack(fill="x")
        tk.Label(header, text="🛡  " + APP_NAME, bg=COLORS["header"], fg="white",
                 font=("Segoe UI", 16, "bold")).pack(side="left", padx=16, pady=10)
        tk.Label(header, text="Linux SSH Log Analyzer & Threat Detection",
                 bg=COLORS["header"], fg="#c7d2fe",
                 font=("Segoe UI", 10)).pack(side="left", pady=(6, 0))
        tk.Label(header, text=f"v{APP_VERSION}", bg=COLORS["header"], fg="#9ca3af",
                 font=("Segoe UI", 9)).pack(side="right", padx=16)

    def _build_toolbar(self):
        bar = ttk.Frame(self, padding=(10, 8))
        bar.pack(fill="x")
        ttk.Button(bar, text="📂  Import Log File", style="Accent.TButton",
                   command=self.import_log).pack(side="left")
        ttk.Button(bar, text="🔍  Run Detection",
                   command=self.run_detection).pack(side="left", padx=6)
        ttk.Button(bar, text="⟳  Refresh", command=self.refresh_all).pack(side="left")
        self.watch_button = ttk.Button(bar, text="👁  Start Live Watch", command=self.toggle_watch)
        self.watch_button.pack(side="left", padx=6)
        self.demo_button = ttk.Button(bar, text="⚡  Start New Live Demo",
                                      style="Accent.TButton", command=self.start_new_live_demo)
        self.demo_button.pack(side="left", padx=4)
        self.live_label = tk.Label(bar, text="", fg="#dc2626", bg=COLORS["bg"],
                                   font=("Segoe UI", 10, "bold"))
        self.live_label.pack(side="left", padx=(0, 6))

        ttk.Label(bar, text="Log year:").pack(side="left", padx=(20, 4))
        self.year_var = tk.StringVar(value=str(datetime.now().year))
        ttk.Spinbox(bar, from_=2000, to=2100, width=6,
                    textvariable=self.year_var).pack(side="left")
        ttk.Label(bar, text="(classic syslog lines have no year)",
                  style="Muted.TLabel").pack(side="left", padx=6)

    # ---------------------------------------------------------------- actions
    def import_log(self):
        try:
            year = int(self.year_var.get())
        except ValueError:
            messagebox.showwarning("Invalid year", "Please enter a valid year, e.g. 2026.")
            return

        sample_dir = os.path.join(BASE_DIR, "logs")
        path = filedialog.askopenfilename(
            title="Select Linux SSH auth log",
            initialdir=sample_dir if os.path.isdir(sample_dir) else BASE_DIR,
            filetypes=[("Log files", "*.log *.txt auth.log*"), ("All files", "*.*")])
        if not path:
            return

        self.set_status(f"Importing {os.path.basename(path)} ...")
        self.config(cursor="watch")
        self.update_idletasks()
        try:
            result = import_log_file(path, year)
        except Exception as e:  # noqa: BLE001
            messagebox.showerror("Import failed", str(e))
            self.set_status("Import failed")
            return
        finally:
            self.config(cursor="")

        if result["already_imported"]:
            prev = result["previous"]
            self.set_status("Import skipped - this file was already imported")
            messagebox.showinfo(
                "Already imported",
                f"This file was already imported, so nothing was added.\n\n"
                f"File: {prev['file_name']}\n"
                f"Imported at: {prev['imported_at']:%Y-%m-%d %H:%M:%S}\n"
                f"Lines: {prev['total_lines']}   Parsed: {prev['parsed_lines']}")
            return

        self.refresh_all()
        self.notebook.select(self.dashboard)
        message = (f"File: {os.path.basename(path)}\n\n"
                   f"Lines read:          {result['total']}\n"
                   f"SSH events parsed:   {result['parsed']}\n"
                   f"Lines skipped:       {result['skipped']}\n"
                   f"New logs stored:     {result['inserted']}\n"
                   f"Duplicates ignored:  {result['duplicates']}\n"
                   f"New alerts:          {result['new_alerts']}")
        self.set_status(f"Imported {result['inserted']} logs, {result['new_alerts']} new alerts")
        messagebox.showinfo("Import complete", message)

    @handle_db_errors
    def run_detection(self):
        result = run_detection()
        self.refresh_all()
        self.set_status(f"Detection finished: {result['checked']} logs checked, "
                        f"{result['new']} new alert(s)")
        messagebox.showinfo("Detection",
                            f"Logs checked: {result['checked']}\n"
                            f"Alerts matched: {result['found']}\n"
                            f"New alerts saved: {result['new']}")

    # ------------------------------------------------------------ live watch
    def toggle_watch(self):
        if self.watcher:
            self.stop_watch()
        else:
            self.start_watch()

    def start_watch(self):
        try:
            year = int(self.year_var.get())
        except ValueError:
            messagebox.showwarning("Invalid year", "Please enter a valid year, e.g. 2026.")
            return
        sample_dir = os.path.join(BASE_DIR, "logs")
        path = filedialog.askopenfilename(
            title="Select the log file to watch",
            initialdir=sample_dir if os.path.isdir(sample_dir) else BASE_DIR,
            filetypes=[("Log files", "*.log *.txt auth.log*"), ("All files", "*.*")])
        if not path:
            return
        from_start = messagebox.askyesno(
            "Live watch",
            "Also process the lines that are already in this file?\n\n"
            "Yes  = read the whole file first, then follow new lines\n"
            "No   = follow only the lines added from now on")
        try:
            self.watcher = LogWatcher(path, from_start=from_start)
        except OSError as e:
            messagebox.showerror("Live watch", str(e))
            return

        self._watch_name = os.path.basename(path)
        self._watch_path = path
        self._watch_year = year
        self._watch_totals = {"logs": 0, "alerts": 0}
        self.watch_button.config(text="⏹  Stop Live Watch")
        self.live_label.config(text=f"● LIVE  {self._watch_name}")
        self.set_status(f"Live watch started on {self._watch_name}")
        self._watch_tick()

    def stop_watch(self):
        # Live Watch বন্ধ করলে চলমান demo-র পরের log লেখাও বন্ধ হবে।
        if self._demo_job is not None:
            self.after_cancel(self._demo_job)
            self._demo_job = None
        self._demo_lines = []
        self._demo_index = 0
        if self._watch_job is not None:
            self.after_cancel(self._watch_job)
            self._watch_job = None
        if self.watcher:
            self.set_status(f"Live watch stopped - {self._watch_totals['logs']} new log(s), "
                            f"{self._watch_totals['alerts']} new alert(s) while watching")
        self.watcher = None
        self._watch_path = ""
        self.watch_button.config(text="👁  Start Live Watch")
        self.live_label.config(text="")
        self.demo_button.config(state="normal", text="⚡  Start New Live Demo")

    def start_new_live_demo(self):
        """Start watching the demo file, then append fresh SSH events automatically."""
        try:
            year = int(self.year_var.get())
        except ValueError:
            messagebox.showwarning("Invalid year", "Please enter a valid year, e.g. 2026.")
            return

        demo_dir = os.path.join(BASE_DIR, "logs")
        os.makedirs(demo_dir, exist_ok=True)
        path = os.path.join(demo_dir, "live_demo.log")
        # ফাইল না থাকলে তৈরি হবে; আগের content কখনো মুছে ফেলা হবে না।
        with open(path, "a", encoding="utf-8"):
            pass

        # অন্য ফাইল watch করা থাকলে সেটি বন্ধ করে demo file watch শুরু করি।
        if self.watcher and os.path.abspath(self._watch_path) != os.path.abspath(path):
            self.stop_watch()

        if not self.watcher:
            try:
                self.watcher = LogWatcher(path, from_start=False)
            except OSError as e:
                messagebox.showerror("Live Demo", str(e))
                return
            self._watch_name = os.path.basename(path)
            self._watch_path = path
            self._watch_year = year
            self._watch_totals = {"logs": 0, "alerts": 0}
            self.watch_button.config(text="⏹  Stop Live Watch")
            self.live_label.config(text=f"● LIVE  {self._watch_name}")
            self.set_status("Live demo started. Waiting for new SSH events...")
            self._watch_tick()

        self._watch_year = year

        # প্রতি run-এ আলাদা IP ও username tag ব্যবহার হয়, তাই আগের demo-র
        # raw_hash-এর সঙ্গে মিলে গিয়ে নতুন log বাদ পড়ে না।
        run_tag = secrets.token_hex(4)
        ip_r1 = f"203.0.113.{secrets.randbelow(200) + 20}"
        ip_r3 = f"198.51.100.{secrets.randbelow(200) + 20}"
        ip_r2 = f"192.0.2.{secrets.randbelow(200) + 20}"
        base_time = datetime.now()
        events = []

        # R1: একই IP থেকে ৮টি ব্যর্থ login (৬ষ্ঠটির পর alert হওয়ার কথা)।
        for i in range(8):
            events.append((ip_r1, f"root_{run_tag}", "fail"))
        # R3: একই IP থেকে ৪টি আলাদা username চেষ্টা।
        for username in ("alice", "bob", "carol", "dave"):
            events.append((ip_r3, f"{username}_{run_tag}", "fail"))
        # R2: ৩টি failure-এর পর একটি successful login।
        for _ in range(3):
            events.append((ip_r2, f"demo_{run_tag}", "fail"))
        events.append((ip_r2, f"demo_{run_tag}", "ok"))

        self._demo_lines = []
        for i, (ip, username, kind) in enumerate(events):
            stamp_time = base_time + timedelta(seconds=i)
            stamp = f"{stamp_time:%b} {stamp_time.day:>2} {stamp_time:%H:%M:%S}"
            port = 42000 + i
            if kind == "ok":
                message = f"Accepted password for {username} from {ip} port {port} ssh2"
            else:
                message = f"Failed password for {username} from {ip} port {port} ssh2"
            self._demo_lines.append(
                f"{stamp} demo-server sshd[{5000 + i}]: {message}"
            )

        self._demo_index = 0
        self.demo_button.config(state="disabled", text="⏳  Demo Running...")
        self.set_status("Generating 16 fresh SSH events. Old database records are preserved.")
        self._write_next_demo_line()

    def _write_next_demo_line(self):
        """Append one simulated event; Live Watch reads and detects it automatically."""
        if not self.watcher or self._demo_index >= len(self._demo_lines):
            self._demo_job = None
            self.demo_button.config(state="normal", text="⚡  Start New Live Demo")
            self.set_status("Live demo finished. New logs and alerts have been added; old data is preserved.")
            return

        path = self._watch_path
        line = self._demo_lines[self._demo_index]
        try:
            with open(path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
                f.flush()
        except OSError as e:
            self.demo_button.config(state="normal", text="⚡  Start New Live Demo")
            self._demo_job = None
            messagebox.showerror("Live Demo", f"Could not write demo log:\n{e}")
            return

        self._demo_index += 1
        self._demo_job = self.after(1000, self._write_next_demo_line)

    def _watch_tick(self):
        """Runs every few seconds: read new lines, store, detect, refresh screen."""
        if not self.watcher:
            return
        try:
            lines = self.watcher.poll()
            if lines:
                result = import_lines(lines, self._watch_name, self._watch_year)
                self._watch_totals["logs"] += result["inserted"]
                self._watch_totals["alerts"] += result["new_alerts"]
                if result["inserted"]:
                    self.refresh_all()
                    self.set_status(f"LIVE: {result['inserted']} new log(s), "
                                    f"{result['new_alerts']} new alert(s)")
        except Exception as e:  # noqa: BLE001
            self.stop_watch()
            messagebox.showerror("Live watch stopped", str(e))
            return
        interval = load_watch_config()["interval_seconds"]
        self._watch_job = self.after(interval * 1000, self._watch_tick)

    def _on_close(self):
        self.stop_watch()
        self.destroy()

    def refresh_all(self):
        for tab in (self.dashboard, self.log_viewer, self.alerts, self.risk, self.admin):
            tab.refresh()

    def show_logs_for_ip(self, ip):
        self.notebook.select(self.log_viewer)
        self.log_viewer.filter_by_ip(ip)

    def set_status(self, text):
        self.status_var.set(f"{datetime.now():%H:%M:%S}  —  {text}")
