import argparse
import sys

from . import menu, parse, progress, rank, report, scan, vulndb

ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def analyze(xml):
    hosts = parse.parse(xml)
    db = vulndb.load_db()
    findings = []
    for h in hosts:
        for s in h.services:
            findings += vulndb.correlate(h, s, db)
            findings += rank.exposure(h, s)
    rank.enrich(findings)
    return hosts, findings


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="netscope",
        description="network attack-surface scanner: turns a scan into ranked, exploitable findings")
    ap.add_argument("targets", nargs="*", help="ip, cidr or hostname (nmap target syntax)")
    ap.add_argument("-p", "--profile", choices=list(scan.PROFILES), default="fast",
                    help="scan profile (default fast; stealth needs root for -sS)")
    ap.add_argument("--ports", help="override ports, nmap -p syntax")
    ap.add_argument("--import", dest="imp", metavar="XML",
                    help="analyze an existing nmap -oX scan instead of scanning")
    ap.add_argument("--min", choices=list(ORDER), default="low", help="hide findings below this severity")
    ap.add_argument("--json", metavar="FILE", help="write findings as JSON")
    ap.add_argument("--md", metavar="FILE", help="write a markdown report")
    ap.add_argument("--nmap", default="nmap", help="path to the nmap binary")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-i", "--menu", action="store_true", help="interactive menu to choose what to scan")
    ap.add_argument("--print-cmd", action="store_true", help="print the nmap command and exit")
    a = ap.parse_args(argv)

    if a.print_cmd:
        print(" ".join(scan.command(a.targets, a.profile, a.ports, a.nmap)))
        return 0

    if a.menu or (not a.imp and not a.targets and sys.stdin.isatty()):
        sel = menu.run_menu(a.nmap)
        if not sel:
            return 0
        mode, value, profile = sel
        if mode == "import":
            a.imp = value
        else:
            a.targets, a.profile = value, profile

    if not a.imp and not a.targets:
        ap.error("give a target to scan, or --import a scan")
    if not a.imp:
        sys.stderr.write("netscope: only scan networks you own or are explicitly authorized to test\n")

    try:
        if a.imp:
            xml = open(a.imp, encoding="utf-8").read()
        elif sys.stderr.isatty():
            render, clear = progress.make_bar()
            xml = scan.run_live(a.targets, a.profile, a.ports, a.nmap, render)
            clear()
        else:
            xml = scan.run(a.targets, a.profile, a.ports, a.nmap)
    except (RuntimeError, OSError) as e:
        sys.stderr.write(f"error: {e}\n")
        return 2

    hosts, findings = analyze(xml)
    findings = [f for f in findings if ORDER[f.severity] >= ORDER[a.min]]

    color = not a.no_color and sys.stdout.isatty()
    sys.stdout.write(report.terminal(hosts, findings, color=color))
    if a.json:
        open(a.json, "w", encoding="utf-8").write(report.to_json(findings))
    if a.md:
        open(a.md, "w", encoding="utf-8").write(report.to_md(hosts, findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
