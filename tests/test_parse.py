"""nmap XML parsing: hosts, open ports and service attributes."""

from netscope import parse


def test_parses_hosts_and_services(nmap_xml):
    hosts = parse.parse(nmap_xml)
    assert [h.ip for h in hosts] == ["10.0.0.5", "10.0.0.6"]
    assert hosts[0].hostname == "lab-box"
    assert hosts[1].hostname == ""


def test_skips_down_host(nmap_xml):
    assert "10.0.0.7" not in [h.ip for h in parse.parse(nmap_xml)]


def test_keeps_only_open_ports(nmap_xml):
    first = parse.parse(nmap_xml)[0]
    assert [s.port for s in first.services] == [21, 22, 443]


def test_reads_service_attributes(nmap_xml):
    ftp = parse.parse(nmap_xml)[0].services[0]
    assert (ftp.name, ftp.product, ftp.version, ftp.proto) == ("ftp", "vsftpd", "2.3.4", "tcp")
    assert ftp.cpe == ["cpe:/a:vsftpd:vsftpd:2.3.4"]


def test_banner_prefers_product_and_version(nmap_xml):
    ssh = parse.parse(nmap_xml)[0].services[1]
    assert ssh.banner() == "OpenSSH 9.6p1 Ubuntu protocol 2.0"


def test_banner_falls_back_to_service_name():
    hosts = parse.parse(
        '<nmaprun><host><status state="up"/><address addr="1.1.1.1" addrtype="ipv4"/>'
        '<ports><port protocol="tcp" portid="23"><state state="open"/>'
        '<service name="telnet"/></port></ports></host></nmaprun>')
    assert hosts[0].services[0].banner() == "telnet"


def test_prefers_ipv4_address():
    hosts = parse.parse(
        '<nmaprun><host><status state="up"/>'
        '<address addr="fe80::1" addrtype="ipv6"/>'
        '<address addr="10.1.2.3" addrtype="ipv4"/></host></nmaprun>')
    assert hosts[0].ip == "10.1.2.3"


def test_falls_back_to_ipv6():
    hosts = parse.parse(
        '<nmaprun><host><status state="up"/>'
        '<address addr="fe80::1" addrtype="ipv6"/></host></nmaprun>')
    assert hosts[0].ip == "fe80::1"


def test_host_without_address_is_unknown():
    hosts = parse.parse('<nmaprun><host><status state="up"/></host></nmaprun>')
    assert hosts[0].ip == "?"


def test_skips_port_without_numeric_id():
    hosts = parse.parse(
        '<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/>'
        '<ports><port protocol="tcp"><state state="open"/></port>'
        '<port protocol="tcp" portid="80"><state state="open"/></port></ports></host></nmaprun>')
    assert [s.port for s in hosts[0].services] == [80]


def test_host_without_ports_still_listed():
    hosts = parse.parse(
        '<nmaprun><host><status state="up"/><address addr="10.0.0.1" addrtype="ipv4"/></host></nmaprun>')
    assert hosts[0].services == []
