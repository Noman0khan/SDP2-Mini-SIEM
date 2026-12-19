# Mini SIEM — Desktop SSH Log Analyzer & Threat Detection

Software Development Project 2 — BUBT, Dept. of CSE
Python · Tkinter/ttk · MySQL · PyInstaller

```
Linux SSH Log File → Python Parser → MySQL → Detection Engine → Tkinter GUI → Alerts + CSV
```

## 1. Setup (Windows)

1. Install **Python 3.10+** (tick *Add Python to PATH*; Tkinter is included).
2. Install **MySQL Server 8** (and MySQL Workbench, optional). Remember the root password.
3. Open the project folder in VS Code and run:
   ```
   pip install -r requirements.txt
   python main.py
   ```
4. On first run a **Database Settings** window appears. Enter host `localhost`, port `3306`,
   your MySQL user/password and database name `mini_siem`, then click **Test & Save**.
   The database and both tables are created automatically (`database/schema.sql` has the same SQL).
   Settings are saved in `config.ini`.

## 2. Demo walkthrough

1. Click **Import Log File** → choose `logs/sample_auth.log` (Log year = 2026).
2. The import summary shows lines read / parsed / skipped / duplicates / new alerts.
   Every imported file is recorded in the `import_history` table (Administration → *Import History*).
   The sample file produces **93 logs and 7 alerts** (3×R1, 2×R2, 2×R3).
3. **Dashboard** — totals, top attacking IPs (double-click → their logs), recent alerts.
4. **Log Viewer** — filter by IP, username, date range, status, severity, event type; double-click for the raw line; **Export CSV** (exports *all* rows that match the filters, not only the rows shown).
5. **Alerts** — filter by severity/rule/status, mark *Acknowledged/Resolved*, **View Logs of IP**, **Export CSV**.
6. **Administration** — password `admin123` (change it in `config.ini`). Archive old logs, archive resolved alerts, restore, delete archived records permanently.
7. Import the same file again → the program says *"Already imported"* and adds nothing
   (the SHA-256 hash of the file is stored in `import_history`, so even a different log year does not bypass it).
   Lines that appear in two *different* files are still ignored one by one (unique `raw_hash` per line).
8. **Live watch** — click **Start Live Watch**, choose a log file (answer *No* to follow only new lines).
   The red **LIVE** label appears; every `interval_seconds` (default 2, `[watch]` in `config.ini`) the app reads the
   lines that were added to the file, stores them, runs detection and refreshes all tabs. Click **Stop Live Watch** to end.
   To produce new lines without a Linux machine, open a second terminal and run:
   `python tests/simulate_live_attack.py logs/live_demo.log` (scenarios: `brute`, `multi`, `success`, `all`).
   These lines are *simulated* - for a real source append the real Ubuntu/WSL `auth.log` instead (see section 9).
   The GUI also has **Start New Live Demo**: one click starts watching `logs/live_demo.log` and automatically appends 16 fresh simulated SSH events (R1, R3, R2). Each run uses new demo IPs/usernames, and old database records are preserved. Stop Live Watch to stop the demo.
9. **Risk & Report** — every IP gets a risk score 0-100 and a level (LOW / MEDIUM / HIGH / CRITICAL) with a recommended action.
   **Generate Report** saves a security report as an HTML file and opens it in the browser (Ctrl+P → Save as PDF).

## 3. Detection rules

| Rule | Condition | Severity |
|------|-----------|----------|
| R1 Brute Force | more than 5 failed logins from one IP within 5 minutes | HIGH |
| R2 Suspicious Success | successful login after ≥3 failures from the same IP in the previous 10 minutes | HIGH |
| R3 Multi-Username | one IP tries ≥3 different usernames within 10 minutes | MEDIUM |

Thresholds and time windows are stored in `config.ini` (section `[detection]`, created automatically on the first run),
so they can be changed without editing the code - also for the packaged .exe:

```
[detection]
r1_failed_threshold = 5      ; alert when MORE than 5 failures (6 or more)
r1_window_minutes = 5
r2_failed_threshold = 3
r2_lookback_minutes = 10
r3_username_threshold = 3
r3_window_minutes = 10
```

Each burst produces **one** alert, and the
`UNIQUE(rule_id, ip_address, alert_time)` key stops duplicates when detection runs again.

## 4. Parsed SSH events

| Log message | event_type | status | severity |
|-------------|-----------|--------|----------|
| `Failed password for root from IP` | FAILED_PASSWORD | FAILED | LOW |
| `Failed password for invalid user X from IP` | FAILED_INVALID_USER | FAILED | MEDIUM |
| `Invalid user X from IP` | INVALID_USER | INFO | MEDIUM |
| `Accepted password for X from IP` | ACCEPTED_PASSWORD | SUCCESS | INFO |
| `Accepted publickey for X from IP` | ACCEPTED_PUBLICKEY | SUCCESS | INFO |

`Invalid user` lines are stored as INFO because sshd normally writes a
`Failed password for invalid user` line right after them; counting both would double the failures.
Both classic (`Oct 30 10:15:01`) and ISO (`2026-10-30T10:15:01+06:00`) timestamps are supported.
Other lines (session opened, disconnects, CRON) are skipped.

## 5. Project structure

```
Mini-SIEM/
├── main.py                    entry point (DB check → GUI)
├── config/settings.py         config.ini handling (database, admin, [detection], [watch], [risk])
├── database/
│   ├── schema.sql             SQL schema (for Workbench / report)
│   ├── db.py                  connection + helper functions
│   ├── log_repository.py      SQL for the logs table
│   ├── alert_repository.py    SQL for the alerts table
│   └── import_repository.py   SQL for the import_history table
├── parser/ssh_parser.py       regex-based SSH log parser
├── detection/
│   ├── rules.py               R1, R2, R3 (pure functions, unit-tested)
│   ├── risk.py                rule-based IP risk score (weights in config.ini [risk])
│   └── engine.py              loads logs, runs rules, saves alerts
├── gui/
│   ├── app.py                 main window, toolbar, tabs
│   ├── dashboard.py           summary cards + tables
│   ├── log_viewer.py          search/filter/export logs
│   ├── alerts_view.py         alert management
│   ├── risk_view.py           Risk & Report tab (IP risk scores, report button)
│   ├── admin_view.py          controlled archive/restore/delete
│   ├── db_settings_dialog.py  MySQL connection dialog
│   └── widgets.py             styles, DataTable, details popup
├── utils/
│   ├── log_importer.py        file-hash check → parse → store → detect workflow
│   ├── log_watcher.py         live watch (reads only new lines, like tail -f)
│   ├── report_generator.py    HTML security report
│   ├── csv_exporter.py        CSV export
│   └── helpers.py             date parsing / formatting / file SHA-256
├── logs/sample_auth.log       demo log with R1/R2/R3 attacks
├── tests/                     unittest + sample log generator + live attack simulator
├── build_exe.bat              PyInstaller build script
└── requirements.txt
```

## 6. Tests

```
python -m unittest discover tests
```
50 tests cover the parser (formats, skipped lines, year rollover), every rule
(including "exactly 5 failures must NOT alert" edge cases), the config.ini thresholds, the file hash,
the live watcher (partial lines, rotation, no repeated lines), the risk score formula, the HTML report
(including escaping of malicious text) and the demo simulator.
`tests/test_database.py` is a full import → duplicate → detection → archive → live watch → risk score → report test on a real MySQL
(it uses a separate database `mini_siem_test` and is skipped automatically if MySQL is not running).
All other tests do not need MySQL.

Regenerate the sample log: `python tests/generate_sample_log.py`

## 7. Build the Windows .exe

Double-click `build_exe.bat` (or run it in a terminal). Output: `dist/MiniSIEM.exe` plus
`dist/logs/`. MySQL Server must still be installed on the PC running the exe.

## 8. Suggested team split (matches the proposal)

| Member | Files |
|--------|-------|
| Noman (Lead/Integration) | `main.py`, `gui/app.py`, `utils/log_importer.py`, README |
| Julfiker (Database) | `database/*` |
| Jarif (Parser) | `parser/ssh_parser.py`, `tests/test_parser.py`, sample logs |
| Tanjim (Detection) | `detection/*`, `tests/test_rules.py` |
| Anisur (GUI & Testing) | `gui/dashboard.py`, `log_viewer.py`, `alerts_view.py`, `admin_view.py`, CSV export |

Out of scope (by design): live log collection, ML detection, automatic IP blocking.

## 9. Real live source (Ubuntu / WSL)

For a *real* `auth.log`: in Ubuntu (WSL or VM) install `openssh-server rsyslog sshpass`, start `ssh` and `rsyslog`,
and let the wrong-password logins happen there. Copy the file to Windows (or on WSL let it write to
`/mnt/c/...`), then use **Start Live Watch** on that file. Example that mirrors new lines to a Windows file:

```
sudo tail -F /var/log/auth.log >> /mnt/c/Users/YOURNAME/Desktop/live_auth.log
```

## 10. Limits (be honest in the demo)

* Live watch is *near* real-time (polling every few seconds) and follows **one file** - there is no network agent.
* The risk score is a transparent, rule-based calculation - it is **not** machine learning / AI.
* Only Linux SSH authentication logs are supported.
