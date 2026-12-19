"""
Simulate a live SSH attack: appends realistic auth.log lines to a file, one by
one, so that Live Watch in Mini SIEM can be demonstrated on Windows without a
Linux machine.

IMPORTANT: these lines are SIMULATED (written by this script), not produced by a
real sshd. For a real source use Ubuntu/WSL (see README) and say so in the demo.

Usage (from the project folder):
    python tests/simulate_live_attack.py logs/live_demo.log            -> all scenarios
    python tests/simulate_live_attack.py logs/live_demo.log brute      -> only R1
    python tests/simulate_live_attack.py logs/live_demo.log multi 0.5  -> only R3, 0.5 s apart

Scenarios: brute (R1), multi (R3), success (R2), all
Then start "Live Watch" in the app and select the same file.
"""

import os
import sys
import time
from datetime import datetime

SCENARIOS = {
    # 8 wrong passwords for root from one IP            -> R1 Brute Force
    "brute": [("203.0.113.50", "root", "fail")] * 8,
    # one IP tries four different usernames             -> R3 Multi-Username
    "multi": [("198.51.100.77", u, "fail") for u in ("alice", "bob", "carol", "dave")],
    # three failures, then a successful login           -> R2 Suspicious Success
    "success": [("192.0.2.99", "demo", "fail")] * 3 + [("192.0.2.99", "demo", "ok")],
}


def make_line(now, ip, user, kind, port):
    stamp = f"{now:%b} {now.day:>2} {now:%H:%M:%S}"
    if kind == "ok":
        msg = f"Accepted password for {user} from {ip} port {port} ssh2"
    else:
        msg = f"Failed password for {user} from {ip} port {port} ssh2"
    return f"{stamp} demo-server sshd[{4000 + port % 900}]: {msg}"


def scenario_lines(name, now=None):
    """Return the log lines of one scenario (timestamps = `now`)."""
    now = now or datetime.now()
    return [make_line(now, ip, user, kind, 40000 + i)
            for i, (ip, user, kind) in enumerate(SCENARIOS[name])]


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 1
    path = argv[1]
    name = argv[2] if len(argv) > 2 else "all"
    interval = float(argv[3]) if len(argv) > 3 else 1.0
    names = list(SCENARIOS) if name == "all" else [name]
    if any(n not in SCENARIOS for n in names):
        print("Unknown scenario. Use: brute, multi, success, all")
        return 1

    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    print(f"Writing simulated attack lines to {path}  (Ctrl+C to stop)")
    with open(path, "a", encoding="utf-8") as f:
        for n in names:
            print(f"--- scenario: {n}")
            for i, (ip, user, kind) in enumerate(SCENARIOS[n]):
                line = make_line(datetime.now(), ip, user, kind, 40000 + i)
                f.write(line + "\n")
                f.flush()                      # make the line visible immediately
                print(line)
                time.sleep(interval)
    print("Done.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
