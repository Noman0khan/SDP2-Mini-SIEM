"""
Dialog for entering MySQL connection settings.
Shown automatically when the app cannot connect to the database.
"""

import tkinter as tk
from tkinter import messagebox, ttk

from config.settings import load_config, save_config
from database.db import init_database
from gui.widgets import COLORS


class DbSettingsDialog(tk.Toplevel):
    def __init__(self, parent, error_message=None):
        super().__init__(parent)
        self.title("Database Settings")
        self.configure(bg=COLORS["bg"])
        self.resizable(False, False)
        self.result = False

        db, _ = load_config()
        frame = ttk.Frame(self, padding=20)
        frame.pack(fill="both", expand=True)

        ttk.Label(frame, text="MySQL Connection", style="Title.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 8))
        if error_message:
            ttk.Label(frame, text=f"Could not connect:\n{error_message}",
                      foreground=COLORS["card_red"], wraplength=360).grid(
                row=1, column=0, columnspan=2, sticky="w", pady=(0, 10))

        self.vars = {}
        fields = [("host", "Host"), ("port", "Port"), ("user", "User"),
                  ("password", "Password"), ("database", "Database name")]
        for i, (key, label) in enumerate(fields, start=2):
            ttk.Label(frame, text=label).grid(row=i, column=0, sticky="w", pady=4)
            var = tk.StringVar(value=db.get(key, ""))
            entry = ttk.Entry(frame, textvariable=var, width=32,
                              show="*" if key == "password" else "")
            entry.grid(row=i, column=1, pady=4, padx=(10, 0))
            self.vars[key] = var

        buttons = ttk.Frame(frame)
        buttons.grid(row=8, column=0, columnspan=2, sticky="e", pady=(14, 0))
        ttk.Button(buttons, text="Cancel", command=self.destroy).pack(side="right")
        ttk.Button(buttons, text="Test & Save", style="Accent.TButton",
                   command=self._save).pack(side="right", padx=6)

        if parent.winfo_viewable():      # a withdrawn parent would hide the dialog
            self.transient(parent)
        self.lift()
        self.focus_force()
        self.grab_set()
        self.bind("<Return>", lambda e: self._save())

    def _save(self):
        values = {k: v.get().strip() for k, v in self.vars.items()}
        if not values["port"].isdigit():
            messagebox.showwarning("Invalid", "Port must be a number.", parent=self)
            return
        if not values["database"].replace("_", "").isalnum():
            messagebox.showwarning("Invalid",
                                   "Database name may contain only letters, numbers and _.",
                                   parent=self)
            return
        save_config(values)
        ok, message = init_database()
        if ok:
            messagebox.showinfo("Connected", "Connection successful. Settings saved.",
                                parent=self)
            self.result = True
            self.destroy()
        else:
            messagebox.showerror("Connection failed", message, parent=self)
