# Investigation Report: SSH Failed-Login Analysis

**Dataset:** `data/auth.log` (synthetic, 1-8 Dec 2026, 3 servers: web01, db01, bastion01)
**Totals:** 2,682 events, 2,190 failed logins, 492 successful logins, 23 unique source IPs with failures.

## Summary

Roughly 98% of failed logins came from five external IPs; the rest are normal staff typos from the internal `10.0.0.0/24` range. One account was very likely compromised.

| # | Finding | Evidence | MITRE ATT&CK |
|---|---------|----------|--------------|
| 1 | Brute force from 3 IPs | `203.0.113.77` (815 failures), `198.51.100.23` (679), `203.0.113.5` (582); each tried ~13 usernames at several attempts per second | T1110.001 Password Guessing |
| 2 | Password spraying | `198.51.100.99`: 54 failures across 18 usernames, 3 tries per user, spaced minutes apart so it stays under rate-based rules | T1110.003 Password Spraying |
| 3 | **Probable account compromise** | `203.0.113.200` failed 35 times against `deploy` on web01, then **logged in successfully** | T1078 Valid Accounts |
| 4 | Username enumeration | About 89% of failures were for users that do not exist (`admin`, `test`, `oracle`, `pi`...) | T1087 Account Discovery |

## How each finding was reached

1. **Triage:** dashboard single values show failures are ~4.5x successes, which is abnormal for 3 internal servers.
2. **Top source IPs table:** three IPs dominate; all external.
3. **Brute force panel:** 10+ failures inside a 5-minute bucket separates the burst attackers from staff typos (1-2 failures).
4. **Spraying report:** many users tried, but very few attempts per user, so rate-based detection misses it.
5. **Possible compromise panel:** joins failures and successes per `src_ip` + `user`. Only `deploy` from `203.0.113.200` appears.

## Recommended response

- Disable password authentication; require SSH keys (`PasswordAuthentication no`).
- Force a credential reset and review `deploy` activity on web01 after the successful login.
- Block the five external IPs and deploy `fail2ban` or rate-limiting.
- Restrict SSH to the VPN/bastion; disable direct root login (`PermitRootLogin no`).
- Alert on "success after 5+ failures", the highest-signal rule in this project.

## Limitations

- Synthetic data: real logs have more noise (cron, key-based logins, `Connection closed` lines).
- Thresholds (10 in 5 min, 5 failures) are examples; tune them against a real baseline.
- No GeoIP/threat-intel enrichment; the sample IPs are from documentation ranges.
