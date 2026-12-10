#!/usr/bin/env python3
"""Generate realistic, synthetic SSH authentication logs for the Splunk demo.

No real data is used. Attacker IPs come from the RFC 5737 documentation ranges
(203.0.113.0/24, 198.51.100.0/24), so they cannot belong to real hosts.

Scenarios baked into the data:
  1. Normal activity      - staff logging in from the internal network, occasional typos
  2. Brute force          - a few IPs hammering root/admin/etc. with hundreds of attempts
  3. Password spraying    - one IP trying a single attempt per user, slowly, across many users
  4. Account compromise   - an attacker fails many times against 'deploy', then gets in
"""
import argparse
import random
from datetime import datetime, timedelta, timezone

SERVERS = ["web01", "db01", "bastion01"]
STAFF = ["alice", "bob", "carol", "dave", "deploy"]
INTERNAL_IPS = [f"10.0.0.{i}" for i in range(10, 40)]
COMMON_GUESSES = ["root", "admin", "test", "oracle", "ubuntu", "postgres",
                  "user", "pi", "guest", "ftp", "git", "support", "mysql"]
BRUTE_IPS = ["203.0.113.5", "203.0.113.77", "198.51.100.23"]
SPRAY_IP = "198.51.100.99"
COMPROMISE_IP = "203.0.113.200"


def line(ts, host, pid, ok, user, ip, invalid=False):
    stamp = ts.strftime("%Y-%m-%dT%H:%M:%S%z")
    port = random.randint(1024, 65535)
    if ok:
        msg = f"Accepted password for {user} from {ip} port {port} ssh2"
    else:
        who = f"invalid user {user}" if invalid else user
        msg = f"Failed password for {who} from {ip} port {port} ssh2"
    return stamp, f"{stamp} {host} sshd[{pid}]: {msg}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--days", type=int, default=7)
    ap.add_argument("--start", default="2026-12-01", help="YYYY-MM-DD (UTC)")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--out", default="data/auth.log")
    args = ap.parse_args()
    random.seed(args.seed)

    start = datetime.strptime(args.start, "%Y-%m-%d").replace(tzinfo=timezone.utc)
    events = []
    pid = lambda: random.randint(1000, 30000)

    for d in range(args.days):
        day = start + timedelta(days=d)

        # 1. Normal staff activity (working hours, mostly successful)
        for _ in range(random.randint(60, 90)):
            ts = day + timedelta(hours=random.randint(7, 19), minutes=random.randint(0, 59),
                                 seconds=random.randint(0, 59))
            user, ip, host = random.choice(STAFF), random.choice(INTERNAL_IPS), random.choice(SERVERS)
            if random.random() < 0.07:  # typo, then success a moment later
                events.append(line(ts, host, pid(), False, user, ip))
                events.append(line(ts + timedelta(seconds=8), host, pid(), True, user, ip))
            else:
                events.append(line(ts, host, pid(), True, user, ip))

        # 2. Brute force bursts (not every attacker every day)
        for ip in BRUTE_IPS:
            if random.random() < 0.7:
                burst_start = day + timedelta(hours=random.randint(0, 23), minutes=random.randint(0, 40))
                host = random.choice(SERVERS)
                for i in range(random.randint(60, 220)):
                    ts = burst_start + timedelta(seconds=i * random.randint(1, 3))
                    user = random.choice(COMMON_GUESSES)
                    invalid = user not in ("root",)  # root exists on the box
                    events.append(line(ts, host, pid(), False, user, ip, invalid))

    # 3. Password spraying: 1 attempt per user, spread over ~2 days
    spray_start = start + timedelta(days=2, hours=1)
    targets = COMMON_GUESSES + STAFF
    for i, user in enumerate(targets * 3):
        ts = spray_start + timedelta(minutes=i * random.randint(8, 15))
        invalid = user not in STAFF and user != "root"
        events.append(line(ts, "bastion01", pid(), False, user, SPRAY_IP, invalid))

    # 4. Account compromise: many failures against 'deploy' then a success
    comp_start = start + timedelta(days=4, hours=2, minutes=30)
    for i in range(35):
        events.append(line(comp_start + timedelta(seconds=i * 2), "web01", pid(), False, "deploy", COMPROMISE_IP))
    events.append(line(comp_start + timedelta(seconds=75), "web01", pid(), True, "deploy", COMPROMISE_IP))

    events.sort(key=lambda e: e[0])
    with open(args.out, "w") as f:
        f.write("\n".join(e[1] for e in events) + "\n")
    print(f"Wrote {len(events)} events to {args.out}")


if __name__ == "__main__":
    main()
