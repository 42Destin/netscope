import ipaddress

from . import parse, scan

PROFILES = {"1": "fast", "2": "top", "3": "full", "4": "stealth", "": "fast"}


def _ask(prompt, default=""):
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


def run_menu(nmap="nmap"):
    print("netscope — interactive")
    print("only scan networks you own or are explicitly authorized to test")
    print()

    nets = _networks()
    subnet = nets[0][2] if nets else ""
    if nets:
        print("detected networks:")
        for iface, ip, net in nets:
            print(f"  {net}   (via {iface}, this host {ip})")
        print()

    print("what do you want to scan?")
    print("  1) find live hosts on your network, then scan them   (recommended)")
    print("  2) scan a whole subnet                               (slower)")
    print("  3) enter a target manually (ip, host or cidr)")
    print("  4) analyze an existing nmap XML file")
    print("  q) quit")
    choice = _ask("> ")
    if choice in (None, "", "q", "Q"):
        return None

    targets = None
    if choice == "1":
        if not subnet:
            subnet = _ask("subnet to sweep (e.g. 192.168.1.0/24): ")
        if not subnet:
            return None
        print(f"sweeping {subnet} for live hosts ...")
        try:
            hosts = parse.parse(scan.discover(subnet, nmap))
        except RuntimeError as e:
            print(f"error: {e}")
            return None
        targets = [h.ip for h in hosts if h.ip and h.ip != "?"]
        if not targets:
            print("no live host found")
            return None
        print("live hosts: " + "   ".join(targets))
    elif choice == "2":
        subnet = subnet or _ask("subnet (e.g. 192.168.1.0/24): ")
        targets = [subnet] if subnet else None
    elif choice == "3":
        t = _ask("target: ")
        targets = t.split() if t else None
    elif choice == "4":
        path = _ask("path to nmap XML: ")
        return ("import", path, None) if path else None
    else:
        return None

    if not targets:
        return None

    print()
    print("profile:  1) fast (top 1000)   2) quick (top 100)   3) full (all ports)   4) stealth (needs sudo)")
    profile = PROFILES.get(_ask("> [1] "), "fast")

    confirm = _ask(f"scan {' '.join(targets)} with profile '{profile}'? [y/N] ")
    if (confirm or "").lower() not in ("y", "yes", "o", "oui"):
        print("cancelled")
        return None
    return ("scan", targets, profile)
