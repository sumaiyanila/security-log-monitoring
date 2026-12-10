#!/usr/bin/env python3
"""Build docs/dashboard.html: a static, no-Splunk preview of the dashboard.

It reads data/auth.log, runs the same logic as the Splunk searches, and embeds the
results in a self-contained HTML page (no server, no libraries, no internet needed).
"""
import collections, json, re
from datetime import datetime

PAT = re.compile(r'^(\S+) (\S+) sshd\[\d+\]: (Failed|Accepted) password for (invalid user )?(\S+) from (\S+) port')
rows = []
for l in open("data/auth.log"):
    m = PAT.match(l)
    ts, server, status, inv, user, ip = m.groups()
    rows.append((datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z"), server, status, bool(inv), user, ip))

F = [r for r in rows if r[2] == "Failed"]
A = [r for r in rows if r[2] == "Accepted"]

kpi = {"failed": len(F), "success": len(A), "attackers": len({r[5] for r in F}),
       "invalid_pct": round(100 * sum(r[3] for r in F) / len(F), 1)}

hourly = collections.OrderedDict()
for r in rows:
    k = r[0].strftime("%Y-%m-%d %H:00")
    hourly.setdefault(k, [0, 0])[0 if r[2] == "Failed" else 1] += 1
timeline = [[k, v[0], v[1]] for k, v in hourly.items()]

fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S")
by_ip = collections.defaultdict(list)
for r in F: by_ip[r[5]].append(r)
top_ips = sorted(([ip, len(v), len({x[4] for x in v}), fmt(min(x[0] for x in v)), fmt(max(x[0] for x in v))]
                  for ip, v in by_ip.items()), key=lambda x: -x[1])[:10]

top_users = collections.Counter(r[4] for r in F).most_common(10)
by_server = collections.Counter(r[1] for r in F).most_common()
by_hour = collections.Counter(r[0].hour for r in F)
hours = [[h, by_hour.get(h, 0)] for h in range(24)]

buckets = collections.defaultdict(lambda: [0, set()])
for r in F:
    t = r[0].replace(minute=r[0].minute // 5 * 5, second=0)
    b = buckets[(t, r[5], r[1])]; b[0] += 1; b[1].add(r[4])
brute = sorted(([fmt(t), ip, s, c, len(u)] for (t, ip, s), (c, u) in buckets.items() if c >= 10),
               key=lambda x: -x[3])[:12]

fs = collections.Counter((r[5], r[4]) for r in F)
last_ok = {}
for r in A: last_ok[(r[5], r[4])] = max(last_ok.get((r[5], r[4]), r[0]), r[0])
comp = [[ip, u, n, fmt(last_ok[(ip, u)])] for (ip, u), n in fs.items() if n >= 5 and (ip, u) in last_ok]

data = dict(kpi=kpi, timeline=timeline, top_ips=top_ips, top_users=top_users, by_server=by_server,
            hours=hours, brute=brute, comp=comp, span=[fmt(rows[0][0]), fmt(rows[-1][0])])
tpl = open("scripts/dashboard_template.html").read()
open("docs/dashboard.html", "w").write(tpl.replace("/*DATA*/null", json.dumps(data)))
print("wrote docs/dashboard.html", kpi, len(brute), comp)
