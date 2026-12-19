"""
Shared GUI pieces: colours, ttk styles, table helper and DB-error decorator.
"""

import functools
import tkinter as tk
from tkinter import messagebox, ttk

from utils.helpers import format_value

# ---------------------------------------------------------------- colours
COLORS = {
    "bg": "#f4f6fa",
    "header": "#1f2a44",
    "header_text": "#ffffff",
    "primary": "#2f6fed",
    "text": "#1f2937",
    "muted": "#6b7280",
    "card_blue": "#2f6fed",
    "card_red": "#dc2626",
    "card_green": "#16a34a",
    "card_orange": "#ea580c",
    "card_purple": "#7c3aed",
}

# Row background per severity / status inside tables
ROW_TAGS = {
    "CRITICAL": "#fca5a5",
    "HIGH": "#fde2e2",
    "MEDIUM": "#ffedd5",
    "LOW": "#fef9c3",
    "SUCCESS": "#dcfce7",
    "RESOLVED": "#e5e7eb",
}


def setup_styles(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    root.configure(bg=COLORS["bg"])

    style.configure(".", font=("Segoe UI", 10), background=COLORS["bg"])
    style.configure("TFrame", background=COLORS["bg"])
    style.configure("TLabel", background=COLORS["bg"], foreground=COLORS["text"])
    style.configure("TLabelframe", background=COLORS["bg"])
    style.configure("TLabelframe.Label", background=COLORS["bg"],
                    foreground=COLORS["text"], font=("Segoe UI", 10, "bold"))
    style.configure("Muted.TLabel", foreground=COLORS["muted"])
    style.configure("Title.TLabel", font=("Segoe UI", 13, "bold"))

    style.configure("TNotebook", background=COLORS["bg"], borderwidth=0)
    style.configure("TNotebook.Tab", padding=(16, 7), font=("Segoe UI", 10, "bold"))
    style.map("TNotebook.Tab",
              background=[("selected", "white")],
              foreground=[("selected", COLORS["primary"])])
    style.map("TCombobox", fieldbackground=[("readonly", "white")],
              selectbackground=[("readonly", "white")],
              selectforeground=[("readonly", COLORS["text"])])

    style.configure("TButton", padding=(10, 5))
    style.configure("Accent.TButton", background=COLORS["primary"], foreground="white")
    style.map("Accent.TButton", background=[("active", "#1f56c9")])
    style.configure("Danger.TButton", background=COLORS["card_red"], foreground="white")
    style.map("Danger.TButton", background=[("active", "#b91c1c")])

    style.configure("Treeview", rowheight=25, font=("Segoe UI", 9))
    style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"))


def handle_db_errors(func):
    """Decorator: show a friendly message box instead of crashing on DB errors."""
    @functools.wraps(func)
    def wrapper(*args, **kwargs):
        try:
            return func(*args, **kwargs)
        except Exception as e:  # noqa: BLE001 - GUI must never crash
            messagebox.showerror("Error", f"Operation failed:\n\n{e}")
            return None
    return wrapper


class DataTable(ttk.Frame):
    """
    A Treeview with scrollbars, click-to-sort headings and severity colours.

    columns: list of (key, title, width)
    """

    def __init__(self, parent, columns, height=15, selectmode="extended"):
        super().__init__(parent)
        self.columns = columns
        self.keys = [c[0] for c in columns]
        self.rows_by_iid = {}

        self.tree = ttk.Treeview(self, columns=self.keys, show="headings",
                                 height=height, selectmode=selectmode)
        for key, title, width in columns:
            self.tree.heading(key, text=title, command=lambda k=key: self._sort(k, False))
            self.tree.column(key, width=width, minwidth=40,
                             stretch=(key in ("reason", "raw_log")), anchor="w")

        for tag, color in ROW_TAGS.items():
            self.tree.tag_configure(tag, background=color)

        ysb = ttk.Scrollbar(self, orient="vertical", command=self.tree.yview)
        xsb = ttk.Scrollbar(self, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        self.rowconfigure(0, weight=1)
        self.columnconfigure(0, weight=1)

    def load(self, rows, tag_keys=("severity",)):
        """Replace the table contents with `rows` (list of dicts)."""
        self.tree.delete(*self.tree.get_children())
        self.rows_by_iid = {}
        for index, row in enumerate(rows):
            iid = str(row.get("id", index))
            tags = [str(row.get(k)) for k in tag_keys if str(row.get(k)) in ROW_TAGS]
            values = [format_value(row.get(k)) for k in self.keys]
            self.tree.insert("", "end", iid=iid, values=values, tags=tags[:1])
            self.rows_by_iid[iid] = row

    def selected_rows(self):
        return [self.rows_by_iid[i] for i in self.tree.selection() if i in self.rows_by_iid]

    def selected_ids(self):
        return [row["id"] for row in self.selected_rows() if "id" in row]

    def all_rows(self):
        """Rows in the order currently shown (respects sorting)."""
        return [self.rows_by_iid[i] for i in self.tree.get_children()]

    def _sort(self, key, reverse):
        items = [(self.tree.set(i, key), i) for i in self.tree.get_children("")]

        def sort_key(item):
            value = item[0]
            try:
                return (0, float(value))
            except ValueError:
                return (1, value.lower())

        items.sort(key=sort_key, reverse=reverse)
        for position, (_, iid) in enumerate(items):
            self.tree.move(iid, "", position)
        self.tree.heading(key, command=lambda: self._sort(key, not reverse))


def show_details(parent, title, row, fields):
    """Pop-up window that shows every field of one record (read-only)."""
    win = tk.Toplevel(parent)
    win.title(title)
    win.configure(bg=COLORS["bg"])
    win.transient(parent.winfo_toplevel())
    win.geometry("640x420")

    frame = ttk.Frame(win, padding=15)
    frame.pack(fill="both", expand=True)
    for r, (key, label) in enumerate(fields):
        ttk.Label(frame, text=label + ":", font=("Segoe UI", 10, "bold")).grid(
            row=r, column=0, sticky="nw", pady=3, padx=(0, 10))
        if key in ("raw_log", "reason"):
            text = tk.Text(frame, height=4, wrap="word", font=("Consolas", 10))
            text.insert("1.0", format_value(row.get(key)))
            text.configure(state="disabled")
            text.grid(row=r, column=1, sticky="ew", pady=3)
        else:
            ttk.Label(frame, text=format_value(row.get(key))).grid(
                row=r, column=1, sticky="w", pady=3)
    frame.columnconfigure(1, weight=1)
    ttk.Button(frame, text="Close", command=win.destroy).grid(
        row=len(fields), column=1, sticky="e", pady=(12, 0))
