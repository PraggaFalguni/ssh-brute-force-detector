# SSH Brute-Force Detector

A small Python script that reads an OpenSSH log, finds IPs that are guessing passwords, ranks them by severity and recommends a next step. It needs Python 3.8 or later and no extra packages.

On the 2,000-line Loghub sample it raises 11 alerts: 2 High, 2 Medium and 7 Low. The worst one is written up in [incident_report.md](incident_report.md).

## Run it

```
python detector.py logs/OpenSSH_2k.log
python detector.py logs/made_up_test.log --out test_alerts.csv
python -m unittest
```

The script prints the alerts and saves them to `alerts.csv`.

To look up the top three IPs on AbuseIPDB, create a free API key there, then run this in PowerShell:

```
$env:ABUSEIPDB_API_KEY="your-key"
python detector.py logs/OpenSSH_2k.log --abuseipdb
```

On Linux or macOS, use `export ABUSEIPDB_API_KEY="your-key"` for the first line. Never commit the key.

## Screenshots

Alerts from the Loghub sample:

![Alerts from the sample log](screenshots/alerts.png)

Test with made-up log lines:

![Break-in test](screenshots/break-in-test.png)

## How it decides

An IP raises an alert when it fails 5 or more passwords within 5 minutes. Severity comes from the most failures seen in any 5-minute window:

| Severity | Rule | Recommended action |
|---|---|---|
| High | A login succeeds after the IP reached the alert threshold | Escalate now, isolate the host, reset the password, block the IP |
| High | 50 or more failures | Block the IP and escalate for review |
| Medium | 20 to 49 failures | Block the IP and watch for a successful login |
| Low | 5 to 19 failures | Check whether the IP is known, then block or close |

Every alert is tagged MITRE ATT&CK [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/).

## Threshold and false positives

Someone who forgets a password usually fails a few times, then stops or gets in. Five failures in five minutes leaves room for that. The numbers are a starting point that I would tune against a server's normal traffic.

These could trigger an alert by mistake:

- A script or backup job that still uses an old password.
- Many people behind one office or VPN address.
- An approved vulnerability scan or penetration test.
- A user who mistypes five times and then logs in. This shows as High, so confirm with the user first.

## Known limits

- **Slow or spread-out attacks are missed.** In the sample, three addresses in 103.207.39.0/24 tried similar usernames, but each failed three times or fewer, so none raised an alert. Grouping by network would help.
- The log has no year, so a log that runs across New Year is not handled.
- It reads a saved file. It does not monitor a live server.
- AbuseIPDB shows an IP's reputation today. The sample log is several years old, so the address may have a different owner now.

## Data

- `logs/OpenSSH_2k.log` is the OpenSSH sample from [Loghub](https://github.com/logpai/loghub). Its licence is in `logs/LOGHUB_LICENSE.txt`. Citation: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu. *Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics.* ISSRE, 2023.
- `logs/made_up_test.log` is **made up** to test the login-after-failures rule. It uses IP ranges reserved for documentation.
