import argparse
import os
import subprocess
import sys
import tempfile
import time
from importlib import resources

from . import exploit, menu, monitor, parse, progress, rank, report, scan, verify, vulndb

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


def collect(a, live=True):
    if a.imp:
        xml = open(a.imp, encoding="utf-8").read()
    elif live and sys.stderr.isatty():
        render, clear = progress.make_bar()
        xml = scan.run_live(a.targets, a.profile, a.ports, a.nmap, render)
        clear()
    else:
        xml = scan.run(a.targets, a.profile, a.ports, a.nmap)
    return analyze(xml)


def auto_resolve(net, nmap):
    hosts = parse.parse(scan.discover(net, nmap))
    ips = [h.ip for h in hosts if h.ip and h.ip != "?"]
    return ips or [net]


def _verify_progress():
    if not sys.stderr.isatty():
        return None

    def vp(i, n, f):
        sys.stderr.write(f"\r  verifying {i}/{n} ...".ljust(40))
        sys.stderr.flush()
    return vp


def run_verify(a, findings, color):
    try:
        results = verify.verify(findings, a.nmap, _verify_progress())
        if sys.stderr.isatty():
            sys.stderr.write("\r" + " " * 40 + "\r")
        sys.stdout.write(report.verification(results, color))
    except RuntimeError as e:
        sys.stderr.write(f"error: {e}\n")


def write_resource(findings, path):
    with open(path, "w", encoding="utf-8") as f:
        f.write(exploit.resource(findings))


def launch_msf(path):
    if not scan.available("msfconsole"):
        sys.stderr.write(f"msfconsole not found; install Metasploit, then run: msfconsole -r {path}\n")
        return
    sys.stderr.write("netscope: opening Metasploit with the staged checks — type 'run' to exploit a module\n")
    try:
        subprocess.run(["msfconsole", "-q", "-r", path])
    except OSError as e:
        sys.stderr.write(f"error launching msfconsole: {e}\n")


def watch_loop(a):
    net, fixed = None, None
    if a.targets:
        if len(a.targets) == 1 and "/" in a.targets[0]:
            net = a.targets[0]
        else:
            fixed = list(a.targets)
    else:
        net = scan.default_network()
    if not net and not fixed:
        sys.stderr.write("error: could not detect a local network; pass a target with --watch\n")
        return 2
    sys.stderr.write(f"netscope: watching {net or ' '.join(fixed)} every {a.watch}s — scan only what you are authorized to\n")
    baseline = None
    try:
        while True:
            try:
                a.targets = auto_resolve(net, a.nmap) if net else fixed
                hosts, findings = collect(a, live=False)
            except (RuntimeError, OSError) as e:
                sys.stderr.write(f"error: {e}\n")
                time.sleep(a.watch)
                continue
            snap = monitor.snapshot(hosts, findings)
            ts = time.strftime("%H:%M:%S")
            if baseline is None:
                sys.stdout.write(report.terminal(hosts, findings, color=sys.stdout.isatty()))
                print(f"[{ts}] baseline set — watching for changes (Ctrl+C to stop)")
                baseline = snap
            else:
                changes = monitor.diff(baseline, snap)
                if changes:
                    print(f"[{ts}] {len(changes)} change(s):")
                    for sign, msg in changes:
                        print(f"  {sign} {msg}")
                    baseline = snap
                else:
                    print(f"[{ts}] no change")
            sys.stdout.flush()
            time.sleep(a.watch)
    except KeyboardInterrupt:
        print("\nstopped")
        return 0


def _example_xml():
    with resources.files("netscope.data").joinpath("example.xml").open(encoding="utf-8") as f:
        return f.read()


def _show(hosts, findings, a, color):
    shown = [f for f in findings if ORDER[f.severity] >= ORDER[a.min]]
    sys.stdout.write(report.terminal(hosts, shown, color=color))
    return shown


def post_scan(a, hosts, findings, color):
    while True:
        print()
        print("next:")
        print("  1) verify findings       safe nmap detection, no exploitation")
        print("  2) exploitation plan     the commands to run yourself")
        print("  3) write Metasploit .rc  a resource script for later")
        print("  4) open Metasploit now   staged checks; you type 'run' to exploit")
        print("  5) filter by severity    show only what matters")
        print("  6) save the report       JSON or Markdown file")
        print("  7) show the report again")
        print("  8) scan something else")
        print("  q) quit")
        ch = menu.ask("> ")
        if ch in (None, "", "q", "Q"):
            return "quit"
        shown = [f for f in findings if ORDER[f.severity] >= ORDER[a.min]]
        if ch == "1":
            run_verify(a, shown, color)
        elif ch == "2":
            sys.stdout.write("\n" + exploit.plan(shown))
        elif ch == "3":
            path = menu.ask("  file [netscope.rc]: ", "netscope.rc")
            if not path:
                continue
            write_resource(shown, path)
            print(f"  wrote {path} — review it, then: msfconsole -r {path}")
            if (menu.ask("  open it in Metasploit now? safe checks only [y/N] ") or "").lower() in ("y", "yes", "o", "oui"):
                launch_msf(path)
        elif ch == "4":
            fd, path = tempfile.mkstemp(prefix="netscope-", suffix=".rc")
            os.close(fd)
            write_resource(shown, path)
            launch_msf(path)
        elif ch == "5":
            print("  show findings at or above:  1) low   2) medium   3) high   4) critical")
            a.min = {"1": "low", "2": "medium", "3": "high", "4": "critical"}.get(menu.ask("  > ") or "", a.min)
            _show(hosts, findings, a, color)
        elif ch == "6":
            print("  format:  1) JSON   2) Markdown")
            fmt = menu.ask("  > ")
            path = menu.ask("  file: ")
            if not path:
                continue
            if fmt == "1":
                open(path, "w", encoding="utf-8").write(report.to_json(shown))
            elif fmt == "2":
                open(path, "w", encoding="utf-8").write(report.to_md(hosts, shown))
            else:
                print("  cancelled")
                continue
            print(f"  wrote {path}")
        elif ch == "7":
            _show(hosts, findings, a, color)
        elif ch == "8":
            return "menu"


def interactive_app(a):
    while True:
        m = menu.main_menu(a.nmap)
        act = m["action"]
        if act == "quit":
            return 0
        if act == "watch":
            a.targets, a.watch = m["targets"], m["interval"]
            return watch_loop(a)
        try:
            if act == "example":
                hosts, findings = analyze(_example_xml())
            elif act == "import":
                a.imp = m["imp"]
                hosts, findings = collect(a)
            else:
                a.targets, a.profile, a.imp = m["targets"], m["profile"], None
                sys.stderr.write("netscope: only scan networks you own or are explicitly authorized to test\n")
                hosts, findings = collect(a)
        except (RuntimeError, OSError) as e:
            sys.stderr.write(f"error: {e}\n")
            continue
        color = not a.no_color and sys.stdout.isatty()
        _show(hosts, findings, a, color)
        if post_scan(a, hosts, findings, color) == "quit":
            return 0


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
    ap.add_argument("--auto", action="store_true",
                    help="auto-detect your local network, find live hosts and scan them, no prompts")
    ap.add_argument("--watch", nargs="?", type=int, const=300, metavar="SECONDS",
                    help="re-scan on an interval and report what changed (default 300s)")
    ap.add_argument("--min", choices=list(ORDER), default="low", help="hide findings below this severity")
    ap.add_argument("--verify", action="store_true",
                    help="confirm findings with nmap safe detection scripts (no exploitation)")
    ap.add_argument("-x", "--exploit", action="store_true",
                    help="print an exploitation plan (Metasploit modules and commands) for you to run")
    ap.add_argument("--rc", metavar="FILE", help="write a Metasploit resource script (staged with 'check')")
    ap.add_argument("--msf", action="store_true",
                    help="open Metasploit with the findings staged as non-destructive checks (you run the exploits)")
    ap.add_argument("--json", metavar="FILE", help="write findings as JSON")
    ap.add_argument("--md", metavar="FILE", help="write a markdown report")
    ap.add_argument("--nmap", default="nmap", help="path to the nmap binary")
    ap.add_argument("--no-color", action="store_true")
    ap.add_argument("-i", "--menu", action="store_true", help="interactive menu (no commands to learn)")
    ap.add_argument("--print-cmd", action="store_true", help="print the nmap command and exit")
    a = ap.parse_args(argv)

    if a.print_cmd:
        print(" ".join(scan.command(a.targets, a.profile, a.ports, a.nmap)))
        return 0

    if a.watch is not None:
        return watch_loop(a)

    if a.auto and not a.targets:
        net = scan.default_network()
        if not net:
            sys.stderr.write("error: could not detect a local network; give a target or use --import\n")
            return 2
        sys.stderr.write(f"netscope: auto-scanning {net}\n")
        try:
            a.targets = auto_resolve(net, a.nmap)
        except (RuntimeError, OSError) as e:
            sys.stderr.write(f"error: {e}\n")
            return 2

    if a.menu or (not a.imp and not a.targets and sys.stdin.isatty()):
        return interactive_app(a)

    if not a.imp and not a.targets:
        ap.error("give a target to scan, or --import a scan")
    if not a.imp:
        sys.stderr.write("netscope: only scan networks you own or are explicitly authorized to test\n")

    try:
        hosts, findings = collect(a)
    except (RuntimeError, OSError) as e:
        sys.stderr.write(f"error: {e}\n")
        return 2

    findings = [f for f in findings if ORDER[f.severity] >= ORDER[a.min]]
    color = not a.no_color and sys.stdout.isatty()
    sys.stdout.write(report.terminal(hosts, findings, color=color))

    if a.verify:
        run_verify(a, findings, color)
    if a.exploit:
        sys.stdout.write("\n" + exploit.plan(findings))
    if a.rc:
        write_resource(findings, a.rc)
        sys.stderr.write(f"netscope: wrote Metasploit resource script to {a.rc} (review before running)\n")
    if a.msf:
        rc = a.rc
        if not rc:
            fd, rc = tempfile.mkstemp(prefix="netscope-", suffix=".rc")
            os.close(fd)
            write_resource(findings, rc)
        launch_msf(rc)
    if a.json:
        open(a.json, "w", encoding="utf-8").write(report.to_json(findings))
    if a.md:
        open(a.md, "w", encoding="utf-8").write(report.to_md(hosts, findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
