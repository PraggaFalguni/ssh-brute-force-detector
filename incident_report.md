# Incident Report: SSH Brute Force from 183.62.140.253

| | |
|---|---|
| **Severity** | High |
| **Status** | Attack attempted. No successful login from this IP in the log |
| **Target** | Host `LabSZ`, SSH service |
| **Time** | Dec 10, 10:54:29 to 11:04:43 (log time, no year or time zone recorded) |
| **MITRE ATT&CK** | T1110.001 Brute Force: Password Guessing |
| **Analyst** | Pragga Falguni Roy Chowdhury |

*This is a practice report based on the public Loghub OpenSSH sample, not a live incident.*

## Summary

One external IP failed 286 SSH password attempts in about 10 minutes, mostly against `root`. The log shows no successful login from it. The sample ends two seconds after its last failed attempt, so the attack may have continued.

## Evidence

- The IP made 286 failed attempts, with a peak of 147 in 5 minutes. A steady rate of about 28 a minute points to an automated tool.
- It tried 10 accounts. `root` took 276 attempts, and the other 10 went to common or guessed names such as `oracle`, `test`, `ubuntu` and `git`.
- The only successful login in the whole sample was `fztu` from 119.137.62.142 at 09:32:20. That is a different IP with no failed attempts, and it came before this attack.

First and last failed attempts:

```
Dec 10 10:54:29 LabSZ sshd[24868]: Failed password for invalid user zhangyan from 183.62.140.253 port 33521 ssh2
Dec 10 11:04:43 LabSZ sshd[25541]: Failed password for root from 183.62.140.253 port 36300 ssh2
```

## Threat intelligence

AbuseIPDB result for 183.62.140.253: no reports on file, confidence score 0%. ISP: CHINANET Guangdong province network (AS4134). Location: Guangzhou, China. Checked on 29 December 2026.

This is the IP's reputation today. The log is several years old, so the result does not prove who used the address during the attack.

## Assessment

This is a true positive: the volume, speed and range of usernames do not fit a user who forgot a password. The impact is low on current evidence because no login succeeded. It is rated High because its peak of 147 failures in 5 minutes is well above the limit of 50.

## Recommended actions

1. Block 183.62.140.253 at the firewall and escalate for review.
2. Check the logs after 11:04:45 for more attempts or any successful login from this IP.
3. Disable direct `root` login over SSH, and use keys instead of passwords.
4. Limit SSH access to a VPN or known addresses, and add automatic blocking such as Fail2ban.
5. Search other servers' logs for the same IP.
