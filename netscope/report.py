import json

C = {
    "reset": "\x1b[0m", "dim": "\x1b[38;5;244m", "bold": "\x1b[1m",
    "critical": "\x1b[38;5;203m", "high": "\x1b[38;5;215m", "medium": "\x1b[38;5;222m",
    "low": "\x1b[38;5;109m", "cyan": "\x1b[38;5;80m", "white": "\x1b[38;5;253m",
}


class Palette:
    def __init__(self, enabled):
        self.on = enabled

    def __call__(self, key, s):
        if not self.on:
            return s
        return f"{C[key]}{s}{C['reset']}"


def _buckets(findings):
    b = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        b[f.severity] += 1
    return b


def terminal(hosts, findings, color=True):
    c = Palette(color)
    out = []
    nports = sum(len(h.services) for h in hosts)
    b = _buckets(findings)
    out.append(c("bold", "netscope") + c("dim", "   network attack-surface report"))
    out.append(c("dim", f"   {len(hosts)} host(s) up    {nports} open port(s)    {len(findings)} finding(s)"))
    out.append("   " + "    ".join(c(s, f"{b[s]} {s}") for s in ("critical", "high", "medium", "low")))
    out.append("")
    by_host = {}
    for f in findings:
        by_host.setdefault(f.host, []).append(f)
    for h in hosts:
        label = h.ip + (f"  ({h.hostname})" if h.hostname else "")
        out.append(c("cyan", "> " + label))
        hf = by_host.get(h.ip, [])
        if not hf:
            out.append(c("dim", "    no known exploitable issue matched the detected versions"))
        for f in hf:
            head = c(f.severity, f"[{f.severity.upper()} {f.score}]")
            tag = f.cve or f.confidence
            out.append(f"    {head} {c('white', f.title)}   {c('dim', tag)}")
            out.append(c("dim", f"         {f.proto}/{f.port}   {f.service}"))
            flags = []
            if f.kev:
                flags.append("CISA-KEV")
            if f.exploit.get("public"):
                flags.append("public exploit")
            if f.exploit.get("msf"):
                flags.append("msf: " + f.exploit["msf"])
            if f.exploit.get("edb"):
                flags.append("edb-id: " + f.exploit["edb"])
            if flags:
                out.append(c("dim", "         " + "   ".join(flags)))
            if f.howto:
                out.append("         " + c("dim", "how  ") + f.howto)
            for r in f.refs:
                out.append(c("dim", "         " + r))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def verification(results, color=True):
    c = Palette(color)
    out = ["", c("bold", "verification") + c("dim", "   nmap safe detection scripts")]
    if not results:
        out.append(c("dim", "   no finding had a detection script to run"))
        return "\n".join(out) + "\n"
    mark = {"VULNERABLE": "critical", "not vulnerable": "low", "unknown": "dim"}
    for f, verdict in results:
        col = mark.get(verdict, "dim")
        loc = f"{f.host} tcp/{f.port}  ({f.nse})"
        out.append(f"   {c(col, '[' + verdict + ']')} {c('white', f.title)}   {c('dim', loc)}")
    return "\n".join(out) + "\n"


def to_json(findings):
    return json.dumps([f.__dict__ for f in findings], indent=2) + "\n"


def to_md(hosts, findings):
    b = _buckets(findings)
    nports = sum(len(h.services) for h in hosts)
    lines = ["# netscope report", "",
             f"- hosts up: **{len(hosts)}**",
             f"- open ports: **{nports}**",
             f"- findings: **{len(findings)}** "
             f"({b['critical']} critical, {b['high']} high, {b['medium']} medium, {b['low']} low)",
             ""]
    by_host = {}
    for f in findings:
        by_host.setdefault(f.host, []).append(f)
    for h in hosts:
        label = h.ip + (f" ({h.hostname})" if h.hostname else "")
        lines += [f"## {label}", ""]
        hf = by_host.get(h.ip, [])
        if not hf:
            lines += ["_No known exploitable issue matched the detected versions._", ""]
            continue
        lines += ["| Sev | Score | Port | Service | Finding | CVE | Exploit |",
                  "|---|---|---|---|---|---|---|"]
        for f in hf:
            ex = []
            if f.exploit.get("msf"):
                ex.append("msf")
            if f.exploit.get("edb"):
                ex.append("edb " + f.exploit["edb"])
            if f.kev:
                ex.append("KEV")
            lines.append(f"| {f.severity} | {f.score} | {f.proto}/{f.port} | {f.service} | "
                         f"{f.title} | {f.cve or '-'} | {', '.join(ex) or '-'} |")
        lines.append("")
        for f in hf:
            if f.howto:
                lines.append(f"- **{f.title}** ({f.cve or f.confidence}): {f.howto}")
                for r in f.refs:
                    lines.append(f"  - {r}")
        lines.append("")
    return "\n".join(lines)
