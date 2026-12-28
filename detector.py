"""Find SSH brute-force attempts in an OpenSSH log and rank them by severity.

Examples:
    python detector.py logs/OpenSSH_2k.log
    python detector.py logs/OpenSSH_2k.log --abuseipdb
"""
import argparse
import csv
import ipaddress
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta

# An IP must reach THRESHOLD failed passwords inside WINDOW to raise an alert.
THRESHOLD = 5
WINDOW = timedelta(minutes=5)

# Severity depends on the most failures seen inside any one window.
MEDIUM_AT = 20
HIGH_AT = 50

# Example line:
# Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for root from 1.2.3.4 port 38926 ssh2
LINE = re.compile(
    r"^(?P<time>\w{3}\s+\d+ \d\d:\d\d:\d\d) \S+ sshd\[\d+\]: "
    r"(?:message repeated (?P<repeat>\d+) times: \[ )?"
    r"(?P<result>Failed|Accepted) (?:password|publickey) for "
    r"(?:invalid user )?(?P<user>.*) from (?P<ip>\S+) port \d+ ssh2"
)


def parse_line(line):
    """Return (time, result, user, ip, count), or None if the line is not a login."""
    match = LINE.match(line)
    if not match:
        return None
    # The log has no year. We only compare times, so any fixed year works.
    time = datetime.strptime("2000 " + match["time"], "%Y %b %d %H:%M:%S")
    # syslog can squash identical lines into "message repeated 5 times".
    count = int(match["repeat"] or 1)
    return time, match["result"], match["user"], match["ip"], count


def find_alerts(lines):
    """Read log lines in time order and return one alert per suspicious IP."""
    recent = defaultdict(deque)   # ip -> times of failures inside the window
    failures = defaultdict(list)  # ip -> times of all failures
    users = defaultdict(Counter)  # ip -> how often each account was tried
    peak = Counter()              # ip -> most failures seen in one window
    breached = {}                 # ip -> account that logged in after the attack

    for line in lines:
        event = parse_line(line)
        if event is None:
            continue
        time, result, user, ip, count = event

        if result == "Accepted":
            # A login only matters here if this IP already looked like an attacker.
            if peak[ip] >= THRESHOLD:
                breached[ip] = user
            continue

        recent[ip].extend([time] * count)
        failures[ip].extend([time] * count)
        users[ip][user] += count
        # Slide the window: drop failures that are now too old.
        while time - recent[ip][0] > WINDOW:
            recent[ip].popleft()
        peak[ip] = max(peak[ip], len(recent[ip]))

    alerts = []
    for ip, most in peak.items():
        if most < THRESHOLD:
            continue
        severity = get_severity(most, ip in breached)
        alerts.append({
            "severity": severity,
            "ip": ip,
            "failures": len(failures[ip]),
            "peak_in_window": most,
            "accounts_tried": len(users[ip]),
            "first_seen": failures[ip][0].strftime("%b %d %H:%M:%S"),
            "last_seen": failures[ip][-1].strftime("%b %d %H:%M:%S"),
            "login_after_failures": breached.get(ip, "no"),
            "mitre": "T1110 Brute Force",
            "action": get_action(severity, ip in breached),
            "top_accounts": users[ip].most_common(3),
        })

    # Possible break-ins first, then the busiest attackers.
    alerts.sort(key=lambda a: (a["ip"] in breached, a["peak_in_window"]), reverse=True)
    return alerts


def get_severity(most, breached):
    if breached or most >= HIGH_AT:
        return "High"
    if most >= MEDIUM_AT:
        return "Medium"
    return "Low"


def get_action(severity, breached):
    if breached:
        return "Escalate now: possible break-in. Isolate host, reset password, block IP"
    if severity == "High":
        return "Block IP and escalate for review"
    if severity == "Medium":
        return "Block IP and watch for a successful login"
    return "Check whether the IP is known, then block or close"


def check_abuseipdb(ip, api_key):
    """Ask AbuseIPDB what it knows about an IP today."""
    if not ipaddress.ip_address(ip).is_global:
        return "skipped (not a public IP)"
    query = urllib.parse.urlencode({"ipAddress": ip, "maxAgeInDays": 365})
    request = urllib.request.Request(
        "https://api.abuseipdb.com/api/v2/check?" + query,
        headers={"Key": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=15) as response:
            data = json.load(response)["data"]
    except (urllib.error.URLError, TimeoutError) as error:
        return f"lookup failed ({error})"
    return (f"score {data['abuseConfidenceScore']}%, {data['totalReports']} reports, "
            f"country {data['countryCode']}, ISP {data['isp']}")


def main():
    parser = argparse.ArgumentParser(description="Detect SSH brute-force attempts.")
    parser.add_argument("logfile")
    parser.add_argument("--out", default="alerts.csv", help="CSV file to write")
    parser.add_argument("--abuseipdb", action="store_true",
                        help="look up the top IPs (needs ABUSEIPDB_API_KEY)")
    parser.add_argument("--top", type=int, default=3, help="how many IPs to look up")
    args = parser.parse_args()

    api_key = os.environ.get("ABUSEIPDB_API_KEY")
    if args.abuseipdb and not api_key:
        parser.error("set the ABUSEIPDB_API_KEY environment variable first")

    with open(args.logfile, encoding="utf-8", errors="replace") as log:
        alerts = find_alerts(log)

    for number, alert in enumerate(alerts):
        accounts = ", ".join(f"{user} ({n})" for user, n in alert.pop("top_accounts"))
        print(f"[{alert['severity'].upper()}] {alert['ip']}  {alert['mitre']}")
        print(f"  {alert['failures']} failures, up to {alert['peak_in_window']} in 5 minutes, "
              f"{alert['first_seen']} to {alert['last_seen']}")
        print(f"  Accounts tried: {alert['accounts_tried']}. Most common: {accounts}")
        if alert["login_after_failures"] != "no":
            print(f"  LOGIN SUCCEEDED as {alert['login_after_failures']}")
        alert["abuseipdb"] = "not checked"
        if args.abuseipdb and number < args.top:
            alert["abuseipdb"] = check_abuseipdb(alert["ip"], api_key)
            print(f"  AbuseIPDB today: {alert['abuseipdb']}")
        print(f"  Action: {alert['action']}\n")

    print(f"{len(alerts)} alerts")
    if alerts:
        with open(args.out, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=alerts[0].keys())
            writer.writeheader()
            writer.writerows(alerts)
        print(f"Saved to {args.out}")


if __name__ == "__main__":
    main()
