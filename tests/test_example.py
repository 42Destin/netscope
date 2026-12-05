"""Regression baseline for the scan that ships with the package.

`netscope/data/example.xml` is what the README and the interactive menu show,
so its numbers are pinned here: a change in the knowledge base or in the
scoring rules has to be a deliberate one.
"""

from importlib import resources

from netscope import cli


def _example():
    with resources.files("netscope.data").joinpath("example.xml").open(encoding="utf-8") as f:
        return cli.analyze(f.read())


def test_example_hosts_and_ports():
    hosts, findings = _example()
    assert [h.ip for h in hosts] == ["192.168.56.102", "192.168.56.110"]
    assert sum(len(h.services) for h in hosts) == 12
    assert len(findings) == 14


def test_example_severity_buckets():
    _, findings = _example()
    buckets = {}
    for f in findings:
        buckets[f.severity] = buckets.get(f.severity, 0) + 1
    assert buckets == {"critical": 3, "high": 4, "medium": 2, "low": 5}


def test_example_top_findings():
    _, findings = _example()
    top = [(f.host, f.port, f.cve) for f in findings[:3]]
    assert top == [
        ("192.168.56.102", 21, "CVE-2011-2523"),
        ("192.168.56.102", 6667, "CVE-2010-2075"),
        ("192.168.56.110", 80, "CVE-2021-41773"),
    ]


def test_example_does_not_flag_patched_hosts():
    _, findings = _example()
    # 192.168.56.110 runs OpenSSH 8.2 (fixed for CVE-2018-15473)
    assert not [f for f in findings if f.host == "192.168.56.110" and f.cve == "CVE-2018-15473"]
    # 192.168.56.102 runs MySQL 5.0.51, outside the 5.5.0 - 5.5.23 range
    assert not [f for f in findings if f.host == "192.168.56.102" and f.cve == "CVE-2012-2122"]


def test_example_scores_are_ordered():
    _, findings = _example()
    scores = [f.score for f in findings]
    assert scores == sorted(scores, reverse=True)
