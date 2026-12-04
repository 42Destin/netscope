import xml.etree.ElementTree as ET

from .model import Host, Service


def parse(xml_text):
    root = ET.fromstring(xml_text)
    hosts = []
    for h in root.findall("host"):
        st = h.find("status")
        if st is not None and st.get("state") == "down":
            continue
        ip = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                ip = a.get("addr")
        hn = ""
        hns = h.find("hostnames")
        if hns is not None:
            n = hns.find("hostname")
            if n is not None:
                hn = n.get("name", "")
        host = Host(ip=ip or "?", hostname=hn)
        ports = h.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                state = p.find("state")
                if state is None or state.get("state") != "open":
                    continue
                s = Service(port=int(p.get("portid")), proto=p.get("protocol", "tcp"), state="open")
                svc = p.find("service")
                if svc is not None:
                    s.name = svc.get("name", "")
                    s.product = svc.get("product", "")
                    s.version = svc.get("version", "")
                    s.extra = svc.get("extrainfo", "")
                    s.cpe = [c.text for c in svc.findall("cpe") if c.text]
                host.services.append(s)
        hosts.append(host)
    return hosts
