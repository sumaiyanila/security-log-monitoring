# Useful SPL for failed-login investigation

All queries use the `ssh_auth` macro (`index=security sourcetype="ssh:auth"`). Set the time range to **All time** for the sample data.

```spl
# Failed vs successful over time
`ssh_auth` | timechart span=1h count BY status

# Which IPs are failing the most, and against how many users?
`ssh_auth` status=Failed | stats count AS failures dc(user) AS users_tried BY src_ip | sort - failures

# Drill into one suspicious IP
`ssh_auth` src_ip="203.0.113.200" | table _time server user status

# Attack velocity: attempts per minute for the top attacker
`ssh_auth` src_ip="203.0.113.77" status=Failed | timechart span=1m count

# Usernames that do not exist on the system (enumeration)
`ssh_auth` status=Failed user_valid=no | stats count BY user | sort - count

# Success after failures (possible compromise)
`ssh_auth` | eval fail=if(status="Failed",1,0), ok=if(status="Accepted",1,0)
| stats sum(fail) AS failures sum(ok) AS successes BY src_ip user
| where failures>=5 AND successes>=1

# Logins from outside the internal network
`ssh_auth` status=Accepted NOT src_ip="10.0.0.*" | table _time server user src_ip

# Failed logins outside business hours (22:00-06:00)
`ssh_auth` status=Failed | eval h=tonumber(strftime(_time,"%H")) | where h>=22 OR h<6 | stats count BY src_ip
```
