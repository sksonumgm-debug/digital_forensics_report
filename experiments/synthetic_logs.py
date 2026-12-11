"""Labelled synthetic authentication and connection logs with the composition of Table 4.3.

    python -m experiments.synthetic_logs <seed> <output.csv>
"""
import csv
import random
import sys
from datetime import datetime, timedelta, timezone

DAY = datetime(2026, 10, 13, tzinfo=timezone.utc)
SERVERS = ["10.10.0.10", "10.10.0.11"]
FIELDS = ["timestamp", "source_ip", "destination_ip", "event_type", "username", "status",
          "bytes", "port", "message", "label", "category"]


def generate(seed):
    rng = random.Random(seed)
    users = [(f"user{index:02d}", [f"10.0.{index}.{host}" for host in (11, 12)]) for index in range(60)]
    events = []

    def add(category, label, source, destination, event_type, user, status, size, port, message):
        moment = DAY + timedelta(seconds=rng.randint(0, 86_399))
        events.append({
            "timestamp": moment.strftime("%Y-%m-%d %H:%M:%S"), "source_ip": source,
            "destination_ip": destination, "event_type": event_type, "username": user,
            "status": status, "bytes": size, "port": port, "message": message,
            "label": label, "category": category,
        })

    for _ in range(1200):
        user, addresses = rng.choice(users)
        add("successful_login", "benign", rng.choice(addresses), rng.choice(SERVERS), "login", user,
            "success", rng.randint(800, 2500), rng.choice((22, 443)), "accepted password")
    failures = {}
    while sum(failures.values()) < 150:
        user, addresses = rng.choice(users)
        address = rng.choice(addresses)
        if failures.get(address, 0) < 2:
            failures[address] = failures.get(address, 0) + 1
            add("single_failed_login", "benign", address, rng.choice(SERVERS), "login", user,
                "failed", 500, 22, "failed password")
    for _ in range(500):
        user, addresses = rng.choice(users)
        add("normal_connection", "benign", rng.choice(addresses), f"192.0.2.{rng.randint(1, 254)}",
            "network_connection", user, "success", rng.randint(15_000, 25_000), rng.choice((80, 443, 53)), "connection")
    for _ in range(20):
        add("nightly_backup", "benign", "10.0.200.5", "10.10.0.50", "file_transfer", "backup",
            "success", rng.randint(12_000_000, 40_000_000), 873, "rsync backup")
    for index in range(4):
        for _ in range(rng.randint(8, 15)):
            add("brute_force", "malicious", f"203.0.113.{10 + index}", rng.choice(SERVERS), "login",
                rng.choice(("root", "admin")), "failed", 500, 22, "failed password")
    for index in range(3):
        for _ in range(4):
            add("low_and_slow_brute_force", "malicious", f"203.0.113.{40 + index}", rng.choice(SERVERS),
                "login", "admin", "failed", 500, 22, "failed password")
    for index in range(3):
        for port in rng.sample(range(1, 1025), rng.randint(15, 25)):
            add("port_scan", "malicious", f"198.51.100.{10 + index}", rng.choice(SERVERS),
                "network_connection", "unknown", "unknown", 60, port, "connection attempt")
    for port in rng.sample(range(1, 1025), 6):
        add("slow_port_scan", "malicious", "198.51.100.40", rng.choice(SERVERS), "network_connection",
            "unknown", "unknown", 60, port, "connection attempt")
    for _ in range(5):
        user, addresses = rng.choice(users)
        add("exfiltration", "malicious", rng.choice(addresses), "198.51.100.200", "file_transfer", user,
            "success", rng.randint(15_000_000, 80_000_000), 443, "upload")
    for _ in range(3):
        user, addresses = rng.choice(users)
        add("small_exfiltration", "malicious", rng.choice(addresses), "198.51.100.201", "file_transfer",
            user, "success", rng.randint(6_000_000, 8_000_000), 8443, "upload")
    events.sort(key=lambda event: event["timestamp"])
    return events


def write(events, path):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(events)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    rows = generate(int(sys.argv[1]))
    write(rows, sys.argv[2])
    print(f"{len(rows)} events, {sum(row['label'] == 'malicious' for row in rows)} malicious")
