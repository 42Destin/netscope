import ipaddress

from . import parse, scan

PROFILES = {"1": "fast", "2": "top", "3": "full", "4": "stealth", "": "fast"}


def ask(prompt, default=""):
    try:
        v = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return None
    return v or default


def _networks():
    out = []
    for iface, cidr in scan.local_networks():
        try:
            net = ipaddress.ip_interface(cidr).network
        except ValueError:
            continue
        if net.is_loopback or net.prefixlen < 16:
            continue
        out.append((iface, cidr.split("/")[0], str(net)))
    return out


def pick_profile():
    print("  scan depth:  1) fast (top 1000)   2) quick (top 100)   3) full (all ports)   4) stealth (sudo)")
    return PROFILES.get(ask("  > [1] "), "fast")


def main_menu(nmap="nmap"):
    print()
    print("netscope — what do you want to do?")
    nets = _networks()
    subnet = nets[0][2] if nets else ""
    if nets:
        print("  (your network: " + "   ".join(n[2] for n in nets) + ")")
    print("  1) scan my network         find live hosts, then scan them")
    print("  2) scan a subnet or target you type it in")
    print("  3) watch my network        re-scan on a timer, report what changes")
    print("  4) analyze an existing nmap XML file")
    print("  5) try the example scan    see a full report without scanning")
    print("  q) quit")
    choice = ask("> ")
    if choice in (None, "", "q", "Q"):
        return {"action": "quit"}

    if choice == "1":
        if not subnet:
            subnet = ask("  subnet to sweep (e.g. 192.168.1.0/24): ")
        if not subnet:
            return {"action": "quit"}
        print(f"  sweeping {subnet} for live hosts ...")
        try:
            hosts = parse.parse(scan.discover(subnet, nmap))
        except RuntimeError as e:
            print(f"  error: {e}")
            return {"action": "quit"}
        ips = [h.ip for h in hosts if h.ip and h.ip != "?"]
        if not ips:
            print("  no live host found")
            return {"action": "quit"}
        print("  live hosts: " + "   ".join(ips))
        return {"action": "scan", "targets": ips, "profile": pick_profile()}

    if choice == "2":
        t = ask("  target (ip, host or cidr): ")
        if not t:
            return {"action": "quit"}
        return {"action": "scan", "targets": t.split(), "profile": pick_profile()}

    if choice == "3":
        net = subnet or ask("  network to watch (e.g. 192.168.1.0/24): ")
        if not net:
            return {"action": "quit"}
        raw = ask("  interval in seconds [300]: ", "300")
        try:
            interval = max(10, int(raw))
        except (TypeError, ValueError):
            interval = 300
        return {"action": "watch", "targets": [net], "interval": interval}

    if choice == "4":
        p = ask("  path to nmap XML: ")
        return {"action": "import", "imp": p} if p else {"action": "quit"}

    if choice == "5":
        return {"action": "example"}

    return {"action": "quit"}
