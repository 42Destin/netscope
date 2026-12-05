"""Service -> CVE correlation: CPE parsing, candidate building and matching."""

import pytest

from netscope import vulndb
from netscope.model import Host, Service


DB = vulndb.load_db()


def _service(**kw):
    base = dict(port=80, proto="tcp", state="open")
    base.update(kw)
    return Service(**base)


def _host(ip="10.0.0.5"):
    return Host(ip=ip)


def _entry(product, versions, name="Test", **kw):
    entry = {"product": product, "versions": versions, "name": name, "cve": "CVE-0000-0000",
             "cvss": 7.5, "access": "remote/unauth"}
    entry.update(kw)
    return entry


@pytest.mark.parametrize("cpe,expected", [
    ("cpe:/a:openssl:openssl:1.0.1f", ("openssl openssl", "1.0.1f")),
    ("cpe:/a:apache:http_server:2.4.49", ("apache http server", "2.4.49")),
    ("cpe:/o:linux:linux_kernel:5.10", ("linux linux kernel", "5.10")),
    ("cpe:2.3:a:openssl:openssl:1.0.2k:*:*:*:*:*:*:*", ("openssl openssl", "1.0.2k")),
    ("cpe:/a:vendor:thing:*", ("vendor thing", "")),
    ("cpe:/a:vendor:thing", ("vendor thing", "")),
])
def test_cpe_parts(cpe, expected):
    assert vulndb._cpe_parts(cpe) == expected


@pytest.mark.parametrize("cpe", ["", None, "not-a-cpe", "cpe:/a", "cpe:2.3:a:x"])
def test_cpe_parts_rejects_junk(cpe):
    assert vulndb._cpe_parts(cpe) is None


def test_candidates_include_banner_and_each_cpe():
    svc = _service(name="http", product="Apache httpd", version="2.4.49",
                   cpe=["cpe:/a:openssl:openssl:1.0.1f", "cpe:/a:zlib:zlib:1.2.11"])
    cands = vulndb.candidates(svc)
    assert ("http apache httpd", "2.4.49") in cands
    assert ("openssl openssl", "1.0.1f") in cands
    assert ("zlib zlib", "1.2.11") in cands


def test_correlate_matches_banner_version():
    svc = _service(name="ftp", product="vsftpd", version="2.3.4")
    hits = vulndb.correlate(_host(), svc, DB)
    assert [f.cve for f in hits] == ["CVE-2011-2523"]
    assert hits[0].confidence == "likely"


def test_correlate_uses_cpe_version_when_banner_has_none():
    # nmap often reports the OpenSSL version only in the CPE.
    svc = _service(name="http", product="Apache httpd", version="2.2.8",
                   cpe=["cpe:/a:openssl:openssl:1.0.1f"])
    cves = [f.cve for f in vulndb.correlate(_host(), svc, DB)]
    assert "CVE-2014-0160" in cves


def test_correlate_rejects_patched_openssl():
    svc = _service(name="http", product="Apache httpd", version="2.2.8",
                   cpe=["cpe:/a:openssl:openssl:1.0.1g"])
    assert "CVE-2014-0160" not in [f.cve for f in vulndb.correlate(_host(), svc, DB)]


def test_correlate_does_not_duplicate_banner_and_cpe_match():
    svc = _service(name="ftp", product="vsftpd", version="2.3.4",
                   cpe=["cpe:/a:vsftpd:vsftpd:2.3.4"])
    hits = vulndb.correlate(_host(), svc, DB)
    assert len([f for f in hits if f.cve == "CVE-2011-2523"]) == 1


def test_short_version_matches_padded_range():
    svc = _service(name="microsoft-ds", product="Samba smbd", version="3.0")
    assert "CVE-2007-2447" in [f.cve for f in vulndb.correlate(_host(), svc, DB)]


def test_wildcard_spec_is_possible_not_likely():
    svc = _service(name="distccd", product="distccd", version="v1")
    hits = [f for f in vulndb.correlate(_host(), svc, DB) if f.cve == "CVE-2004-2687"]
    assert hits and hits[0].confidence == "possible"


def test_no_version_with_concrete_spec_does_not_match():
    svc = _service(name="ftp", product="vsftpd")
    assert vulndb.correlate(_host(), svc, DB) == []


def test_unrelated_product_does_not_match():
    svc = _service(name="ssh", product="OpenSSH", version="9.6")
    assert vulndb.correlate(_host(), svc, DB) == []


def test_finding_carries_host_port_and_exploit_data():
    svc = _service(port=6667, name="irc", product="UnrealIRCd", version="3.2.8.1")
    finding = vulndb.correlate(_host("10.9.9.9"), svc, DB)[0]
    assert (finding.host, finding.port, finding.proto) == ("10.9.9.9", 6667, "tcp")
    assert finding.exploit["msf"].startswith("exploit/")


def test_correlate_against_custom_db():
    db = [_entry("thingd", "==1.2"), _entry("thingd", ">=2.0", name="Later")]
    svc = _service(product="thingd", version="1.2")
    assert [f.title for f in vulndb.correlate(_host(), svc, db)] == ["Test"]


def test_db_entries_are_well_formed():
    required = {"product", "name", "versions", "cvss"}
    for entry in DB:
        assert required <= set(entry), entry
        assert isinstance(entry["cvss"], (int, float))
        assert 0 <= float(entry["cvss"]) <= 10
        assert entry["versions"] == "*" or entry["versions"].strip()


def test_every_db_entry_matches_its_own_range():
    # A spec that cannot match anything is a silently dead entry.
    from netscope import version
    for entry in DB:
        spec = entry["versions"]
        if spec == "*" or " - " not in spec:
            continue
        low = spec.split(" - ")[0].strip()
        assert version.matches(low, spec), f"{entry['product']} {spec} rejects its own lower bound"
