def snapshot(hosts, findings):
    snap = {"hosts": {}, "findings": {}}
    for h in hosts:
        snap["hosts"][h.ip] = {s.port for s in h.services}
    for f in findings:
        snap["findings"][(f.host, f.port, f.cve or f.title)] = f.severity
    return snap


def diff(old, new):
    """Return (sign, message) changes between two snapshots.

    ``+`` new host/port/finding, ``-`` removed, ``~`` a finding whose severity
    changed.  Severity changes were invisible while the diff compared only the
    set of keys, so a finding that escalated from medium to critical between
    two runs read as "no change".
    """
    lines = []
    oh, nh = set(old["hosts"]), set(new["hosts"])
    for ip in sorted(nh - oh):
        lines.append(("+", f"new host {ip} ({len(new['hosts'][ip])} open ports)"))
    for ip in sorted(oh - nh):
        lines.append(("-", f"host gone {ip}"))
    for ip in sorted(oh & nh):
        for p in sorted(new["hosts"][ip] - old["hosts"][ip]):
            lines.append(("+", f"{ip} tcp/{p} now open"))
        for p in sorted(old["hosts"][ip] - new["hosts"][ip]):
            lines.append(("-", f"{ip} tcp/{p} closed"))
    of, nf = old["findings"], new["findings"]
    for key in sorted(set(nf) - set(of)):
        host, port, label = key
        lines.append(("+", f"new finding [{nf[key]}] {label}  on {host} tcp/{port}"))
    for key in sorted(set(of) - set(nf)):
        host, port, label = key
        lines.append(("-", f"gone [{of[key]}] {label}  on {host} tcp/{port}"))
    for key in sorted(set(of) & set(nf)):
        if of[key] != nf[key]:
            host, port, label = key
            lines.append(("~", f"severity {of[key]} -> {nf[key]} {label}  on {host} tcp/{port}"))
    return lines
