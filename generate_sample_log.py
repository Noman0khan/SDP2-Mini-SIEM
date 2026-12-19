"""
Generate logs/sample_auth.log — a realistic SSH auth log that contains
normal activity plus attacks that trigger R1, R2 and R3.

Run:  python tests/generate_sample_log.py
"""

import os
import random
from datetime import datetime, timedelta

random.seed(42)
HOST = "web01"
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                   "logs", "sample_auth.log")

lines = []
pid = [20000]


def emit(t, msg, prog="sshd"):
    pid[0] += random.randint(1, 9)
    stamp = f"{t:%b} {t.day:>2} {t:%H:%M:%S}"
    tag = f"{prog}[{pid[0]}]" if prog != "CRON" else f"CRON[{pid[0]}]"
    lines.append((t, f"{stamp} {HOST} {tag}: {msg}"))


def port():
    return random.randint(30000, 65000)


def accepted(t, user, ip, method="password"):
    emit(t, f"Accepted {method} for {user} from {ip} port {port()} ssh2")
    emit(t + timedelta(seconds=1),
         f"pam_unix(sshd:session): session opened for user {user}(uid=1001) by (uid=0)")


def failed(t, user, ip, invalid=False):
    if invalid:
        emit(t, f"Invalid user {user} from {ip} port {port()}")
    who = f"invalid user {user}" if invalid else user
    emit(t + timedelta(seconds=1), f"Failed password for {who} from {ip} port {port()} ssh2")


day1 = datetime(2026, 10, 28)
day2 = datetime(2026, 10, 29)
day3 = datetime(2026, 10, 30)

# ---- normal daily activity (employees)
for day in (day1, day2, day3):
    for user, ip, hour in [("alice", "192.168.1.20", 9), ("bob", "192.168.1.21", 10),
                           ("deploy", "10.0.0.15", 2), ("alice", "192.168.1.20", 14)]:
        t = day + timedelta(hours=hour, minutes=random.randint(0, 50))
        accepted(t, user, ip, random.choice(["password", "publickey"]))
        emit(t + timedelta(minutes=random.randint(20, 90)),
             f"Received disconnect from {ip} port {port()}:11: disconnected by user")
    # cron noise (not SSH, must be skipped by the parser)
    emit(day + timedelta(hours=6, minutes=25),
         "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", "CRON")

# a user mistyped password once, then logged in (should NOT alert)
t = day1 + timedelta(hours=11, minutes=5)
failed(t, "bob", "192.168.1.21")
accepted(t + timedelta(seconds=20), "bob", "192.168.1.21")

# ---- R1: brute force on root (12 failures in ~3 minutes)
t = day1 + timedelta(hours=13, minutes=2)
for i in range(12):
    failed(t + timedelta(seconds=i * 15), "root", "203.0.113.45")
emit(t + timedelta(minutes=4),
     f"Connection closed by authenticating user root 203.0.113.45 port {port()} [preauth]")

# ---- slow scanner: only 5 failures spread over 20 min (should NOT trigger R1)
t = day1 + timedelta(hours=16)
for i in range(5):
    failed(t + timedelta(minutes=i * 4), "root", "91.92.93.94")

# ---- R2: guessing then success (compromised account!)
t = day2 + timedelta(hours=1, minutes=40)
for i in range(4):
    failed(t + timedelta(seconds=i * 40), "admin", "198.51.100.23")
accepted(t + timedelta(minutes=3, seconds=10), "admin", "198.51.100.23")

# ---- R3: username enumeration (4 different invalid users, slow, no R1)
t = day2 + timedelta(hours=4, minutes=10)
for i, user in enumerate(["test", "guest", "oracle", "ubuntu"]):
    failed(t + timedelta(minutes=i * 2), user, "45.33.12.9", invalid=True)

# ---- R1 + R3 together: botnet spraying many usernames fast
t = day2 + timedelta(hours=22, minutes=30)
users = ["root", "admin", "pi", "postgres", "git", "ftpuser", "support", "user"]
for i in range(20):
    u = users[i % len(users)]
    failed(t + timedelta(seconds=i * 10), u, "185.220.101.4", invalid=(u != "root"))

# ---- day 3: the brute forcer comes back
t = day3 + timedelta(hours=3, minutes=15)
for i in range(8):
    failed(t + timedelta(seconds=i * 20), "root", "203.0.113.45")

# ---- R2 again: attacker succeeds with publickey after password failures
t = day3 + timedelta(hours=8, minutes=45)
for i in range(3):
    failed(t + timedelta(seconds=i * 30), "deploy", "203.0.113.77")
accepted(t + timedelta(minutes=2), "deploy", "203.0.113.77", "publickey")

lines.sort(key=lambda x: x[0])
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    f.write("\n".join(line for _, line in lines) + "\n")
print(f"Wrote {len(lines)} lines to {OUT}")
