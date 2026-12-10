# Security Log Monitoring

Detecting and investigating SSH authentication attacks with Splunk.

This project ingests SSH authentication logs into Splunk, extracts the fields needed for analysis, and provides a dashboard and a set of detection searches for **brute force attacks, password spraying and possible account compromise**. It includes an incident-style investigation report and mappings to the MITRE ATT&CK framework.

![Dashboard](docs:dashboard.png)

A static copy of the dashboard is available in [`docs/dashboard.html`](docs/dashboard.html) and can be opened in any browser without Splunk.

## Overview

| | |
|---|---|
| **Goal** | Identify malicious login activity in SSH logs and present it clearly to an analyst |
| **Data** | Synthetic `sshd` logs (2,682 events, 3 servers, 8 days) generated with four attack scenarios |
| **Tools** | Splunk (SPL, Simple XML dashboards, `props.conf` field extractions), Python, Docker |
| **Frameworks** | MITRE ATT&CK: T1110.001, T1110.003, T1078, T1087 |

## Key findings

| Finding | Evidence |
|---|---|
| Brute force from three external IPs | 815, 679 and 582 failed logins each, at several attempts per second |
| Password spraying | One IP made 54 attempts across 18 usernames (about 3 per user), spaced minutes apart |
| **Probable account compromise** | 35 failed logins against `deploy` from one IP, followed by a successful login |
| Username enumeration | 89% of failed logins targeted accounts that do not exist |

The full analysis, including the investigation steps and recommended response, is in [`docs/investigation-report.md`](docs/investigation-report.md).

## Detections

| Detection | Logic | ATT&CK |
|---|---|---|
| Brute force | 10 or more failed logins from one IP within 5 minutes | T1110.001 |
| Password spraying | One IP, 10 or more usernames, 3 or fewer attempts per user | T1110.003 |
| Possible compromise | A successful login after 5 or more failures from the same IP and user | T1078 |
| User enumeration | Failed logins for usernames that do not exist on the host | T1087 |

Each detection is saved as a report in the app (`savedsearches.conf`) and can be converted into a scheduled alert.

## Dashboard

- Headline metrics: failed logins, successful logins, unique attacking IPs, share of attempts on non-existent users
- Failed versus successful logins over time
- Top source IPs, most targeted usernames, failures by server and by hour of day
- Brute force detections and possible compromises
- Time range and server filters

## Repository structure

```
security-log-monitoring/
├── splunk_app/security_monitor/   Splunk app: field extractions, macro, saved searches, dashboard
├── data/auth.log                  Sample SSH log data
├── docs/
│   ├── investigation-report.md    Findings, methodology and response recommendations
│   ├── splunk-queries.md          SPL queries for failed-login investigation
│   └── dashboard.html             Static dashboard preview
├── scripts/
│   ├── generate_logs.py           Sample log generator
│   └── build_preview.py           Builds the static dashboard preview
└── docker-compose.yml             Local Splunk environment
```

## Getting started

### Option 1: Docker

```bash
git clone https://github.com/sumaiyanila/security-log-monitoring.git
cd security-log-monitoring
SPLUNK_PASSWORD='ChangeMe-123' docker compose up -d
```

Once Splunk has started (about two minutes), load the sample data:

```bash
docker exec -u splunk security-log-monitoring /opt/splunk/bin/splunk add oneshot /data/auth.log \
  -index security -sourcetype ssh:auth -auth admin:ChangeMe-123
```

Open <http://localhost:8000>, sign in as `admin`, and go to **Apps → Security Monitor**. Set the time range to **All time**.

### Option 2: Existing Splunk installation

1. Copy `splunk_app/security_monitor` to `$SPLUNK_HOME/etc/apps/` and restart Splunk.
2. Go to **Settings → Add Data → Upload**, choose `data/auth.log`, and set the sourcetype to `ssh:auth` and the index to `security`.
3. Open the **Security Monitor** app.

### Using your own logs

Configure a monitor input for `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL). The sample data uses ISO 8601 timestamps; for standard syslog timestamps, adjust `TIME_FORMAT` and the `EXTRACT-` expressions in `props.conf`.

## Example investigation

```spl
`ssh_auth` | eval fail=if(status="Failed",1,0), ok=if(status="Accepted",1,0)
| stats sum(fail) AS failures sum(ok) AS successes BY src_ip user
| where failures>=5 AND successes>=1
```

Returns the `deploy` account and the source IP that logged in after 35 failed attempts. More queries are in [`docs/splunk-queries.md`](docs/splunk-queries.md).

## Recommended mitigations

- Disable SSH password authentication and require keys
- Disable direct root login and restrict SSH access to a VPN or bastion host
- Rate-limit or ban repeated failures (for example with `fail2ban`)
- Alert on a successful login following repeated failures
- Reset credentials and review activity for any account matching the compromise detection

## Limitations

- The data is synthetic. Real logs contain more noise, and detection thresholds should be tuned against a baseline.
- No GeoIP or threat-intelligence enrichment is applied.
- Coverage is limited to password-based SSH authentication.

## Skills demonstrated

Log analysis · Splunk SPL · Field extraction · Detection engineering · Dashboard design · MITRE ATT&CK mapping · Incident write-up · Python · Docker

## Author

**Sumaiya Akter** · [GitHub](https://github.com/sumaiyanila)

## License

Released under the [MIT License](LICENSE).
