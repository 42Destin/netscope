"""Exposure rules and exploitability scoring."""

import pytest

from netscope import rank
from netscope.model import Finding, Host, Service


def _host(ip="10.0.0.5"):
    return Host(ip=ip)


def _service(name, port=80, proto="tcp", product="", version=""):
    return Service(port=port, proto=proto, state="open", name=name, product=product, version=version)


def _finding(**kw):
    base = dict(host="10.0.0.5", port=80, proto="tcp", service="svc", title="t", cvss=5.0,
                access="remote", confidence="likely", kev=False,
                exploit={"public": False, "msf": "", "edb": ""}, howto="", refs=[])
    base.update(kw)
    return Finding(**base)


def test_exposure_flags_cleartext_service():
    hits = rank.exposure(_host(), _service("telnet", 23))
    assert len(hits) == 1
    assert hits[0].confidence == "exposure"
    assert hits[0].port == 23
    assert "tcpdump" in hits[0].howto


def test_exposure_ignores_unknown_service():
    assert rank.exposure(_host(), _service("ssh", 22)) == []


def test_exposure_matches_service_name_case_insensitively():
    assert rank.exposure(_host(), _service("Redis", 6379))


def test_exposure_carries_nse_script_when_known():
    finding = rank.exposure(_host(), _service("ftp", 21))[0]
    assert finding.nse == "ftp-anon"
    assert finding.cve == ""


@pytest.mark.parametrize("name,port,snippet", [
    ("ms-wbt-server", 3389, "BlueKeep"),
    ("microsoft-ds", 445, "MS17-010"),
    ("mongodb", 27017, "mongosh"),
])
def test_exposure_howto_is_actionable(name, port, snippet):
    assert snippet in rank.exposure(_host(), _service(name, port))[0].howto


def test_score_weights_cvss():
    # 5.0 * 7 = 35, remote +4
    assert rank.score(_finding(cvss=5.0, access="remote")) == 39


def test_score_adds_public_exploit_msf_kev_and_unauth():
    f = _finding(cvss=5.0, access="remote/unauth", kev=True,
                 exploit={"public": True, "msf": "exploit/x", "edb": ""})
    assert rank.score(f) == 35 + 12 + 6 + 10 + 6 + 4


def test_score_is_capped_at_100():
    f = _finding(cvss=10.0, access="remote/unauth", kev=True,
                 exploit={"public": True, "msf": "exploit/x", "edb": "1"})
    assert rank.score(f) == 100


def test_possible_confidence_is_discounted():
    f = _finding(cvss=5.0, confidence="possible")
    assert rank.score(f) == int(round((35 + 4) * 0.7))


def test_exposure_confidence_is_discounted():
    f = _finding(cvss=5.0, confidence="exposure")
    assert rank.score(f) == int(round((35 + 4) * 0.8))


@pytest.mark.parametrize("score,sev", [(100, "critical"), (85, "critical"), (84, "high"),
                                       (65, "high"), (64, "medium"), (40, "medium"),
                                       (39, "low"), (0, "low")])
def test_severity_thresholds(score, sev):
    assert rank.severity(score) == sev


def test_enrich_sorts_by_score_then_cvss():
    low = _finding(cvss=1.0)
    high = _finding(cvss=9.0)
    tie_a = _finding(cvss=5.0, title="a")
    tie_b = _finding(cvss=5.0, title="b")
    ranked = rank.enrich([low, tie_a, high, tie_b])
    assert [f.title for f in ranked] == ["t", "a", "b", "t"]
    assert ranked[0].severity == "high"
    assert ranked[-1].severity == "low"


def test_enrich_sets_score_and_severity():
    f = _finding(cvss=9.8, kev=True, access="remote/unauth")
    rank.enrich([f])
    assert f.score > 0
    assert f.severity in ("low", "medium", "high", "critical")
