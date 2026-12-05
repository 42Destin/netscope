"""Shared fixtures: nmap XML, findings and a callable CLI.

Nothing here needs nmap, root or a network: every test drives the offline
paths (`parse`, the knowledge base, ranking and the report writers).
"""

import pytest

from netscope import cli


NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV" version="7.94">
<host>
  <status state="up" reason="arp-response"/>
  <address addr="10.0.0.5" addrtype="ipv4"/>
  <hostnames><hostname name="lab-box" type="PTR"/></hostnames>
  <ports>
    <port protocol="tcp" portid="21">
      <state state="open"/>
      <service name="ftp" product="vsftpd" version="2.3.4">
        <cpe>cpe:/a:vsftpd:vsftpd:2.3.4</cpe>
      </service>
    </port>
    <port protocol="tcp" portid="22">
      <state state="open"/>
      <service name="ssh" product="OpenSSH" version="9.6p1 Ubuntu" extrainfo="protocol 2.0">
        <cpe>cpe:/a:openbsd:openssh:9.6p1</cpe>
      </service>
    </port>
    <port protocol="tcp" portid="443">
      <state state="open"/>
      <service name="http" product="Apache httpd" version="2.4.49">
        <cpe>cpe:/a:apache:http_server:2.4.49</cpe>
      </service>
    </port>
    <port protocol="tcp" portid="3306">
      <state state="closed"/>
      <service name="mysql" product="MySQL" version="5.5.20"/>
    </port>
  </ports>
</host>
<host>
  <status state="up"/>
  <address addr="10.0.0.6" addrtype="ipv4"/>
  <ports>
    <port protocol="tcp" portid="6379">
      <state state="open"/>
      <service name="redis" product="Redis key-value store" version="5.0.7"/>
    </port>
  </ports>
</host>
<host>
  <status state="down"/>
  <address addr="10.0.0.7" addrtype="ipv4"/>
</host>
</nmaprun>
"""


@pytest.fixture
def nmap_xml():
    return NMAP_XML


@pytest.fixture
def xml_file(tmp_path, nmap_xml):
    path = tmp_path / "scan.xml"
    path.write_text(nmap_xml, encoding="utf-8")
    return str(path)


@pytest.fixture
def run_cli(tmp_path, capsys):
    """Call the CLI in-process and return (exit code, stdout, stderr)."""

    def run(*argv):
        code = cli.main(list(argv))
        out, err = capsys.readouterr()
        return code, out, err

    return run


@pytest.fixture
def out_path(tmp_path):
    return str(tmp_path / "out.txt")
