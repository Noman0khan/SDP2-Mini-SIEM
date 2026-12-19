"""
Mini SIEM — entry point.

Run:  python main.py
"""

import sys
from tkinter import messagebox

from database.db import init_database
from gui.app import MiniSiemApp
from gui.db_settings_dialog import DbSettingsDialog


def main():
    app = MiniSiemApp()

    # Make sure MySQL is reachable and the tables exist before showing data.
    ok, message = init_database()
    while not ok:
        app.withdraw()
        dialog = DbSettingsDialog(app, error_message=message)
        app.wait_window(dialog)
        if not dialog.result:
            messagebox.showerror("Mini SIEM", "A MySQL connection is required. Exiting.")
            app.destroy()
            sys.exit(1)
        ok, message = init_database()

    app.deiconify()
    app.refresh_all()
    app.set_status("Connected to MySQL. Use 'Import Log File' to load an SSH auth log.")
    app.mainloop()


if __name__ == "__main__":
    main()
