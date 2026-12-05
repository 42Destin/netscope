import ipaddress

from . import parse, scan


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


def main_menu(nmap="nmap"):
    print()
    print("netscope")
    nets = _networks()
    subnet = nets[0][2] if nets else ""
    if subnet:
        print(f"  (your network: {subnet})")
    print("  1) scan my network    find live hosts, then scan them")
    print("  2) scan a target      ip, host or subnet you type in")
    print("  q) quit")
    choice = ask("> ")
    if choice in (None, "", "q", "Q"):
        return {"action": "quit"}

    if choice == "1":
        if not subnet:
            subnet = ask("  subnet (e.g. 192.168.1.0/24): ")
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
        return {"action": "scan", "targets": ips}

    if choice == "2":
        t = ask("  target (ip, host or cidr): ")
        return {"action": "scan", "targets": t.split()} if t else {"action": "quit"}

    return {"action": "quit"}
