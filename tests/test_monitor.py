"""Snapshot diffing used by `--watch` and `--diff`."""

from netscope import monitor
from netscope.model import Finding, Host, Service


def _host(ip, *ports):
    h = Host(ip=ip)
    for p in ports:
        h.services.append(Service(port=p, proto="tcp", state="open"))
    return h


def _finding(host="10.0.0.5", port=80, cve="CVE-1", severity="high"):
    return Finding(host=host, port=port, proto="tcp", service="s", title="t",
                   cvss=5.0, access="remote", confidence="likely", kev=False,
                   exploit={"public": False, "msf": "", "edb": ""}, howto="", refs=[],
                   cve=cve, score=50, severity=severity)


def _snap(hosts, findings):
    return monitor.snapshot(hosts, findings)


def test_snapshot_groups_ports_by_host():
    snap = _snap([_host("1.1.1.1", 22, 80)], [])
    assert snap["hosts"] == {"1.1.1.1": {22, 80}}
    assert snap["findings"] == {}


def test_snapshot_keys_findings_by_host_port_and_cve_or_title():
    snap = _snap([], [_finding(), _finding(port=443, cve="")])
    assert set(snap["findings"]) == {("10.0.0.5", 80, "CVE-1"), ("10.0.0.5", 443, "t")}


def test_diff_reports_new_and_gone_hosts():
    changes = monitor.diff(_snap([_host("1.1.1.1", 80)], []), _snap([_host("2.2.2.2", 22, 80)], []))
    assert ("+", "new host 2.2.2.2 (2 open ports)") in changes
    assert ("-", "host gone 1.1.1.1") in changes


def test_diff_reports_opened_and_closed_ports():
    changes = monitor.diff(_snap([_host("1.1.1.1", 22)], []), _snap([_host("1.1.1.1", 22, 443)], []))
    assert ("+", "1.1.1.1 tcp/443 now open") in changes
    changes = monitor.diff(_snap([_host("1.1.1.1", 22, 443)], []), _snap([_host("1.1.1.1", 22)], []))
    assert ("-", "1.1.1.1 tcp/443 closed") in changes


def test_diff_reports_new_and_gone_findings():
    old = _snap([_host("1.1.1.1", 80)], [])
    new = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1", severity="medium")])
    assert ("+", "new finding [medium] CVE-1  on 1.1.1.1 tcp/80") in monitor.diff(old, new)
    assert ("-", "gone [medium] CVE-1  on 1.1.1.1 tcp/80") in monitor.diff(new, old)


def test_diff_reports_severity_change():
    old = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1", severity="medium")])
    new = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1", severity="critical")])
    changes = monitor.diff(old, new)
    assert changes == [("~", "severity medium -> critical CVE-1  on 1.1.1.1 tcp/80")]


def test_diff_reports_downgrade_too():
    old = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1", severity="critical")])
    new = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1", severity="low")])
    assert monitor.diff(old, new) == [("~", "severity critical -> low CVE-1  on 1.1.1.1 tcp/80")]


def test_diff_is_empty_for_identical_snapshots():
    snap = _snap([_host("1.1.1.1", 80)], [_finding(host="1.1.1.1")])
    assert monitor.diff(snap, snap) == []


def test_diff_output_is_sorted():
    old = _snap([_host("1.1.1.1", 80)], [])
    new = _snap([_host("3.3.3.3", 1), _host("2.2.2.2", 2)], [])
    assert [msg for _, msg in monitor.diff(old, new)] == [
        "new host 2.2.2.2 (1 open ports)",
        "new host 3.3.3.3 (1 open ports)",
        "host gone 1.1.1.1",
    ]
