"""Synthetic log generator — fictional data, clearly labelled synthetic.

Injected patterns (so the detectors have something real to find):
- 203.0.113.45: brute-force SSH attack, 8 failed logins in ~5 minutes.
- 198.51.100.23: port scanner, 15 distinct destination ports in ~8 minutes,
  plus 25 denied connections.
Background traffic is normal: a handful of accepted logins, ordinary
allowed connections, and a few malformed lines (bad lines are counted,
not hidden).
"""

import random
from datetime import datetime, timedelta

BRUTE_FORCE_IP = "203.0.113.45"
SCANNER_IP = "198.51.100.23"
NORMAL_IPS = ["192.168.1.10", "192.168.1.11", "192.168.1.12", "10.0.0.8"]
START = datetime(2026, 1, 15, 9, 0, 0)


def _fmt_auth(ts: datetime, result: str, user: str, ip: str, port: int) -> str:
    return (
        f"{ts.strftime('%b %d %H:%M:%S')} server sshd[1234]: {result} password "
        f"for {user} from {ip} port {port} ssh2"
    )


def _fmt_fw(ts: datetime, action: str, proto: str, src: str, sport: int,
            dst: str, dport: int) -> str:
    return (
        f"{ts.isoformat()}Z {action} {proto} {src}:{sport} -> {dst}:{dport}"
    )


def generate_auth_log(seed: int = 42) -> str:
    rng = random.Random(seed)
    lines = []  # (timestamp, line) pairs, sorted by time at the end
    # Background: normal accepted logins spread over the morning.
    for i in range(12):
        ts = START + timedelta(minutes=rng.randint(0, 240))
        lines.append((ts, _fmt_auth(ts, "Accepted", rng.choice(["alice", "bob", "ops"]),
                               rng.choice(NORMAL_IPS), rng.randint(40000, 50000))))
    # Background: a couple of isolated failures from normal hosts (below threshold).
    for i in range(3):
        ts = START + timedelta(minutes=rng.randint(0, 240))
        lines.append((ts, _fmt_auth(ts, "Failed", "alice",
                               rng.choice(NORMAL_IPS), rng.randint(40000, 50000))))
    # Injected brute force: 8 failures in ~5 minutes from one IP.
    base = START + timedelta(minutes=30)
    for i in range(8):
        ts = base + timedelta(seconds=i * 38)
        lines.append((ts, _fmt_auth(ts, "Failed", rng.choice(["root", "admin", "test"]),
                               BRUTE_FORCE_IP, 51000 + i)))
    # A few malformed lines (kept at the end so the log still starts with real events).
    bad = [
        "this line is not a log line at all",
        "Jan 15 10:00:00 server sshd[1234]: something else happened",
    ]
    lines.sort(key=lambda item: item[0])
    return "\n".join(line for _, line in lines) + "\n" + "\n".join(bad) + "\n"


def generate_firewall_log(seed: int = 42) -> str:
    rng = random.Random(seed)
    lines = []  # (timestamp, line) pairs, sorted by time at the end
    # Background: allowed traffic to common ports.
    for i in range(40):
        ts = START + timedelta(minutes=rng.randint(0, 240), seconds=rng.randint(0, 59))
        lines.append((ts, _fmt_fw(ts, "ALLOW", "TCP", rng.choice(NORMAL_IPS),
                             rng.randint(40000, 50000), "10.0.0.5",
                             rng.choice([80, 443, 53]))))
    # Injected scanner: 15 distinct ports in ~8 minutes, then denied attempts.
    base = START + timedelta(minutes=60)
    for i, port in enumerate(range(20, 35)):
        ts = base + timedelta(seconds=i * 30)
        lines.append((ts, _fmt_fw(ts, "ALLOW", "TCP", SCANNER_IP,
                             40000 + i, "10.0.0.5", port)))
    for i in range(25):
        ts = base + timedelta(minutes=10 + i)
        lines.append((ts, _fmt_fw(ts, "DENY", "TCP", SCANNER_IP,
                             41000 + i, "10.0.0.5", 22)))
    # A malformed line (kept at the end so the log still starts with real events).
    lines.sort(key=lambda item: item[0])
    return "\n".join(line for _, line in lines) + "\n" + "garbage line with no structure\n"
